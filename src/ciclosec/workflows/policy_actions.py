"""Evaluate project-scoped scan policies as a workflow action."""

from uuid import UUID

from django.contrib.admin.models import ADDITION
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction

from ciclosec.assets.models import Asset, Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.findings.policies import evaluate_scan_policies
from ciclosec.scans.models import ScanRun
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.definitions import PolicyStep, WorkflowDefinition
from ciclosec.workflows.execution import _get_claim, _settle_step
from ciclosec.workflows.models import WorkflowPolicyResult, WorkflowRun, WorkflowScanAttempt
from ciclosec.workflows.services import _audit


@transaction.atomic
def evaluate_policy_step(*, run_id: int, step_id: str, token: UUID) -> None:
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version__workflow").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    definition = WorkflowDefinition.model_validate(run.version.definition)
    spec = next(step for step in definition.steps if step.id == step_id)
    if not isinstance(spec, PolicyStep):
        raise ValidationError("The workflow step is not a policy evaluation.")
    if not workflow_action_allowed(run, "evaluate_policy"):
        raise PermissionDenied("Workflow policy authorization was revoked.")
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    if project.archived:
        raise PermissionDenied("The workflow project is archived.")
    scan_id = spec.scan_id
    if spec.scan_step is not None:
        previous = run.steps.get(step_id=spec.scan_step)
        if previous.status != previous.Status.SUCCEEDED:
            raise ValidationError("The referenced scan step did not succeed.")
        scan_id = WorkflowScanAttempt.objects.get(step=previous, number=previous.attempts).scan_id
    if scan_id is None:
        raise ValidationError("The policy scan is missing.")
    scan = ScanRun.objects.select_for_update().get(pk=scan_id)
    if spec.scan_step is not None and scan.status != ScanRun.Status.SUCCEEDED:
        raise ValidationError("The referenced scan is not successful.")
    asset = Asset.objects.select_for_update().get(pk=scan.asset_id)
    if asset.project_id != project.pk:
        raise PermissionDenied("The policy scan is outside the workflow project.")
    result = evaluate_scan_policies(asset_id=asset.pk, scan_run_id=scan.pk, actor_id=actor_id)
    recorded = WorkflowPolicyResult.objects.create(
        step=state,
        scan=scan,
        outcome=result["outcome"],
        execution_status=result["execution_status"],
        policy_count=result["policy_count"],
    )
    _audit(actor_id, recorded, ADDITION)
    _settle_step(
        run, state, definition, "failed" if recorded.outcome in spec.fail_on else "succeeded"
    )
