"""Scan reservations and result reconciliation for administrator-requested workflows."""

from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection, transaction
from django.db.transaction import TransactionManagementError

from ciclosec.assets.models import Asset, Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import get_effective_config
from ciclosec.scans.models import ScanRun
from ciclosec.scans.services import (
    ScanAssetInvalid,
    dispatch_scan,
    reserve_manual_scan_for_locked_asset,
)
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.definitions import ScanStep, WorkflowDefinition
from ciclosec.workflows.execution import StepOutcome, _get_claim, _settle_step
from ciclosec.workflows.models import WorkflowRun, WorkflowScanAttempt, WorkflowStepRun


@dataclass(frozen=True)
class ScanSubmission:
    scan_id: int
    delivery: Literal["accepted", "uncertain", "pending"]


def authorize_scan_start(scan_id: int) -> tuple[bool, int | None]:
    """Lock and recheck workflow authorization immediately before a worker claims a scan."""
    if not connection.in_atomic_block:
        raise TransactionManagementError("Workflow scan authorization requires a transaction.")
    attempt = (
        WorkflowScanAttempt.objects.filter(scan_id=scan_id)
        .values("number", "step_id", "step__run_id", "step__run__requested_by_id")
        .first()
    )
    if attempt is None:
        return True, None
    ConfigurationState.objects.select_for_update().get(pk=1)
    authorized = (
        get_user_model()
        .objects.select_for_update()
        .filter(pk=attempt["step__run__requested_by_id"], is_active=True, is_superuser=True)
        .exists()
    )
    run = (
        WorkflowRun.objects.select_for_update()
        .select_related("version__workflow")
        .get(pk=attempt["step__run_id"])
    )
    state = WorkflowStepRun.objects.get(pk=attempt["step_id"], run=run)
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    return (
        authorized
        and not project.archived
        and get_effective_config().scanning.execution.allow_on_demand
        and workflow_action_allowed(run, "scan")
        and run.status == WorkflowRun.Status.RUNNING
        and state.status == WorkflowStepRun.Status.RUNNING
        and state.claim_token is not None
        and state.attempts == attempt["number"],
        project.pk,
    )


def _scan_definition(run: WorkflowRun, step_id: str) -> tuple[WorkflowDefinition, ScanStep]:
    definition = WorkflowDefinition.model_validate(run.version.definition)
    step = next(step for step in definition.steps if step.id == step_id)
    if not isinstance(step, ScanStep):
        raise ValidationError("The workflow step is not a scan.")
    return definition, step


def _dispatch(scan_id: int, kind: str) -> bool:
    from ciclosec.scanners.tasks import (
        scan_container_image_task,
        scan_ip_target_task,
        scan_repository_task,
        scan_web_target_task,
    )

    senders: dict[str, Any] = {
        Asset.Kind.CONTAINER_IMAGE: scan_container_image_task.delay,
        Asset.Kind.REPOSITORY: scan_repository_task.delay,
        Asset.Kind.DOMAIN: scan_web_target_task.delay,
        Asset.Kind.WEB_SERVICE: scan_web_target_task.delay,
        Asset.Kind.IP_ADDRESS: scan_ip_target_task.delay,
    }
    return dispatch_scan(scan_id, senders[kind])


def start_scan_step(*, run_id: int, step_id: str, token: UUID) -> ScanSubmission:
    """Reserve and publish once; ambiguous delivery is never automatically repeated."""
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    with transaction.atomic(durable=True):
        _lock_administrator(actor_id)
        run = (
            WorkflowRun.objects.select_for_update()
            .select_related("version__workflow")
            .get(pk=run_id)
        )
        state = _get_claim(run, step_id, token)
        _, spec = _scan_definition(run, step_id)
        existing = WorkflowScanAttempt.objects.filter(step=state, number=state.attempts).first()
        if existing is not None:
            metadata = existing.scan.metadata
            if not isinstance(metadata, dict):
                raise ValidationError("The scan has invalid delivery metadata.")
            if metadata.get("dispatch_uncertain") is True:
                return ScanSubmission(existing.scan_id, "uncertain")
            if metadata.get("initial_dispatch_pending") is True:
                return ScanSubmission(existing.scan_id, "pending")
            return ScanSubmission(existing.scan_id, "accepted")
        if not workflow_action_allowed(run, "scan"):
            raise PermissionDenied("Workflow scan authorization was revoked.")
        project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
        if project.archived:
            raise PermissionDenied("The workflow project is archived.")
        if not get_effective_config().scanning.execution.allow_on_demand:
            raise PermissionDenied("On-demand scans are disabled.")
        asset = Asset.objects.select_for_update().filter(pk=spec.asset_id, project=project).first()
        if asset is None:
            raise ValidationError("The workflow asset is outside the project.")
        try:
            scan = reserve_manual_scan_for_locked_asset(
                asset,
                actor_id=actor_id,
                channel="workflow",
                repository_credential_override=spec.credential_secret_provider is not None,
            )
        except ScanAssetInvalid as error:
            raise ValidationError(str(error)) from None
        WorkflowScanAttempt.objects.create(step=state, number=state.attempts, scan=scan)
        delivery: Literal["accepted", "uncertain", "pending"] = "pending"

        def publish() -> None:
            nonlocal delivery
            delivery = "accepted" if _dispatch(scan.pk, asset.kind) else "uncertain"

        transaction.on_commit(publish)
    return ScanSubmission(scan.pk, delivery)


@transaction.atomic
def reconcile_scan_step(
    *, run_id: int, step_id: str, token: UUID
) -> Literal["waiting", "retrying", "completed"]:
    """Advance only after the referenced scan has a durable terminal status."""
    run = WorkflowRun.objects.select_for_update().select_related("version").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    definition, _ = _scan_definition(run, step_id)
    attempt = WorkflowScanAttempt.objects.get(step=state, number=state.attempts)
    scan = ScanRun.objects.select_for_update().get(pk=attempt.scan_id)
    if scan.status in (ScanRun.Status.QUEUED, ScanRun.Status.RUNNING):
        return "waiting"
    outcome: StepOutcome
    if scan.status == ScanRun.Status.SUCCEEDED:
        outcome = "succeeded"
    elif scan.status == ScanRun.Status.FAILED:
        outcome = "retryable_failure"
    elif scan.status in (ScanRun.Status.PARTIAL, ScanRun.Status.CANCELLED):
        outcome = "failed"
    else:
        raise ValidationError("The scan has an unknown status.")
    _settle_step(run, state, definition, outcome)
    return "retrying" if state.status == WorkflowStepRun.Status.PENDING else "completed"
