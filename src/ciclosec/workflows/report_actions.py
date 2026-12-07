"""Generate bounded workflow reports and retain them for a limited time."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.models import Asset, Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.scans.models import ReportHistoryEntry, ScanRun
from ciclosec.scans.report_renderers import FORMATS, MAX_REPORT_BYTES, render_report
from ciclosec.scans.reports import build_report, record_report_history
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.definitions import ReportStep, WorkflowDefinition
from ciclosec.workflows.execution import _get_claim, _settle_step
from ciclosec.workflows.models import (
    WorkflowReportArtifact,
    WorkflowRun,
    WorkflowScanAttempt,
    WorkflowStepRun,
)
from ciclosec.workflows.services import _audit


@dataclass(frozen=True)
class WorkflowReport:
    content: bytes
    content_type: str
    extension: str
    expires_at: datetime


@transaction.atomic
def generate_report_step(*, run_id: int, step_id: str, token: UUID) -> None:
    """Render, audit and settle atomically, retaining only the bounded output."""
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version__workflow").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    definition = WorkflowDefinition.model_validate(run.version.definition)
    spec = next(step for step in definition.steps if step.id == step_id)
    if not isinstance(spec, ReportStep):
        raise ValidationError("The workflow step is not a report.")
    if not workflow_action_allowed(run, "report"):
        raise PermissionDenied("Workflow report authorization was revoked.")
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    if project.archived:
        raise PermissionDenied("The workflow project is archived.")
    scan_id = spec.scan_id
    if spec.scan_step is not None:
        previous = run.steps.get(step_id=spec.scan_step)
        if previous.status != WorkflowStepRun.Status.SUCCEEDED:
            raise ValidationError("The referenced scan step did not succeed.")
        scan_id = WorkflowScanAttempt.objects.get(step=previous, number=previous.attempts).scan_id
    if scan_id is not None:
        scan = ScanRun.objects.select_for_update().get(pk=scan_id)
        if spec.scan_step is not None and scan.status != ScanRun.Status.SUCCEEDED:
            raise ValidationError("The referenced scan is not successful.")
        asset = Asset.objects.select_for_update().get(pk=scan.asset_id)
    else:
        if spec.asset_id is None:
            raise ValidationError("The report asset is missing.")
        asset = Asset.objects.select_for_update().get(pk=spec.asset_id)
    if asset.project_id != project.pk:
        raise PermissionDenied("The report asset is outside the workflow project.")
    report = build_report(
        actor_id=actor_id,
        scan_id=scan_id,
        asset_id=asset.pk if scan_id is None else None,
        include_packages=spec.include_packages,
        include_evidence=spec.include_evidence,
        include_licenses=spec.include_licenses,
        include_project_metrics=spec.include_project_metrics,
    )
    content = render_report(report, spec.format)
    artifact = WorkflowReportArtifact.objects.create(
        step=state,
        asset=asset,
        format=spec.format,
        content=content,
        expires_at=timezone.now() + timedelta(hours=24),
    )
    record_report_history(
        report, actor_id=actor_id, format=spec.format, channel=ReportHistoryEntry.Channel.WORKFLOW
    )
    _audit(actor_id, artifact, ADDITION)
    _settle_step(run, state, definition, "succeeded")


@transaction.atomic
def get_workflow_report(
    *, actor_id: int, run_id: int, step_id: str, ci_identity_id: UUID | None = None
) -> WorkflowReport:
    """Release an unexpired report only to a currently authorized administrator."""
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version__workflow").get(pk=run_id)
    if ci_identity_id is not None and (
        run.channel != WorkflowRun.Channel.CI
        or run.ci_identity_id != ci_identity_id
        or run.requested_by_id != actor_id
        or not workflow_action_allowed(run, "report")
    ):
        raise PermissionDenied("The CI workflow report authorization was revoked.")
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    artifact = WorkflowReportArtifact.objects.select_for_update().get(
        step__run=run, step__step_id=step_id
    )
    asset = Asset.objects.select_for_update().get(pk=artifact.asset_id)
    if project.archived or asset.project_id != project.pk:
        raise PermissionDenied("The report is outside the active workflow project.")
    if artifact.expires_at <= timezone.now():
        raise ValidationError("The workflow report has expired.")
    if (
        artifact.format not in FORMATS
        or not artifact.content
        or len(artifact.content) > MAX_REPORT_BYTES
    ):
        raise ValidationError("The workflow report is invalid.")
    mime, extension = FORMATS[artifact.format]
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(artifact),
        object_id=str(artifact.pk),
        object_repr=f"workflows.WorkflowReportArtifact #{artifact.pk}",
        action_flag=CHANGE,
        change_message=(
            f"Workflow report retrieved by CI identity #{ci_identity_id}"
            if ci_identity_id is not None
            else "Workflow report retrieved"
        ),
    )
    return WorkflowReport(bytes(artifact.content), mime, extension, artifact.expires_at)


def cleanup_expired_workflow_reports() -> int:
    """Delete expired report content without removing run or audit metadata."""
    deleted, _ = WorkflowReportArtifact.objects.filter(expires_at__lte=timezone.now()).delete()
    return deleted
