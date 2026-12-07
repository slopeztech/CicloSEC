"""Recoverable workflow execution using persisted claims and action reservations."""

import logging

from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError

from ciclosec.intelligence.manual_sync_service import ManualSyncUnavailable
from ciclosec.scans.reports import ReportError
from ciclosec.scans.services import (
    ActiveScanError,
    RepositoryScannerNetworkNotAuthorized,
    ScanQueueFullError,
)
from ciclosec.workflows.account_actions import create_user_step, set_user_active_step
from ciclosec.workflows.definitions import (
    CreateUserStep,
    IntelligenceStep,
    PolicyStep,
    ReportStep,
    ScanStep,
    SecretStep,
    SetUserActiveStep,
    WorkflowDefinition,
)
from ciclosec.workflows.execution import StepClaim, claim_ready_steps, complete_step
from ciclosec.workflows.intelligence_actions import (
    reconcile_intelligence_step,
    start_intelligence_step,
)
from ciclosec.workflows.models import WorkflowRun, WorkflowStepRun
from ciclosec.workflows.policy_actions import evaluate_policy_step
from ciclosec.workflows.report_actions import generate_report_step
from ciclosec.workflows.scan_actions import reconcile_scan_step, start_scan_step
from ciclosec.workflows.secret_actions import WorkflowSecretError, manage_secret_step

logger = logging.getLogger(__name__)


def _process_claim(run: WorkflowRun, claim: StepClaim, definition: WorkflowDefinition) -> None:
    spec = next(step for step in definition.steps if step.id == claim.step_id)
    try:
        if isinstance(spec, ScanStep):
            start_scan_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
            reconcile_scan_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
        elif isinstance(spec, IntelligenceStep):
            start_intelligence_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
            reconcile_intelligence_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
        elif isinstance(spec, ReportStep):
            generate_report_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
        elif isinstance(spec, CreateUserStep):
            create_user_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
        elif isinstance(spec, SetUserActiveStep):
            set_user_active_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
        elif isinstance(spec, SecretStep):
            manage_secret_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
        elif isinstance(spec, PolicyStep):
            evaluate_policy_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
    except (ActiveScanError, ScanQueueFullError):
        logger.info("Workflow %s step %s is waiting for scan capacity", run.pk, claim.step_id)
    except (
        ValidationError,
        PermissionDenied,
        ObjectDoesNotExist,
        ReportError,
        ManualSyncUnavailable,
        RepositoryScannerNetworkNotAuthorized,
        WorkflowSecretError,
    ):
        logger.warning("Workflow %s step %s could not be processed", run.pk, claim.step_id)
        try:
            complete_step(run_id=run.pk, step_id=claim.step_id, token=claim.token, outcome="failed")
        except ValidationError:
            # A concurrent worker may have settled the claim or reserved an external action.
            logger.warning(
                "Workflow %s step %s requires reconciliation or has already settled",
                run.pk,
                claim.step_id,
            )


def process_workflow_run(run_id: int) -> None:
    """Revisit running claims before claiming newly ready work; never republish reservations."""
    run = WorkflowRun.objects.select_related("version").get(pk=run_id)
    if run.status != WorkflowRun.Status.RUNNING:
        return
    definition = WorkflowDefinition.model_validate(run.version.definition)
    running = list(
        run.steps.filter(
            status=WorkflowStepRun.Status.RUNNING, claim_token__isnull=False
        ).values_list("step_id", "claim_token")
    )
    for step_id, token in running:
        if token is not None:
            _process_claim(run, StepClaim(step_id=step_id, token=token), definition)
    for claim in claim_ready_steps(run_id=run_id, limit=50):
        _process_claim(run, claim, definition)


def process_running_workflows() -> int:
    """Revisit persisted runs even after a worker or broker interruption."""
    run_ids = WorkflowRun.objects.filter(status=WorkflowRun.Status.RUNNING).values_list(
        "pk", flat=True
    )
    count = 0
    for run_id in run_ids.iterator():
        process_workflow_run(run_id)
        count += 1
    return count
