"""Tracked manual intelligence synchronization for workflow steps."""

from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection, transaction
from django.utils import timezone

from ciclosec.assets.models import Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.common.models import ConfigurationState
from ciclosec.intelligence.manual_sync_service import (
    ACTIVE_STATUSES,
    PROVIDER_TASKS,
    ManualSyncUnavailable,
    _dispatch_manual_sync,
    _reserve_manual_sync,
)
from ciclosec.intelligence.models import ManualSyncAuditEntry, ManualSyncRequest
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.definitions import IntelligenceStep, WorkflowDefinition
from ciclosec.workflows.execution import StepOutcome, _get_claim, _settle_step
from ciclosec.workflows.models import (
    WorkflowIntelligenceAttempt,
    WorkflowIntelligenceDelivery,
    WorkflowRun,
    WorkflowStepRun,
)

SUPPORTED_PROVIDERS = frozenset(
    {
        "nvd",
        "osv",
        "github_advisories",
        "cisa_kev",
        "epss",
        "debian_osv",
        "ubuntu_osv",
        "redhat_osv",
        "alpine_osv",
    }
)
CHAINED_PROVIDERS = SUPPORTED_PROVIDERS - {"nvd", "github_advisories", "cisa_kev"}


@dataclass(frozen=True)
class IntelligenceSubmission:
    provider: str
    reservation_id: int | None
    status: str
    duplicate: bool


def _submission(attempt: WorkflowIntelligenceAttempt) -> IntelligenceSubmission:
    reservation = attempt.reservation
    if reservation is not None:
        reservation.refresh_from_db()
    return IntelligenceSubmission(
        provider=attempt.provider,
        reservation_id=attempt.reservation_id,
        status=reservation.status if reservation is not None else "conflict",
        duplicate=attempt.duplicate,
    )


def start_intelligence_step(
    *, run_id: int, step_id: str, token: UUID
) -> IntelligenceSubmission | tuple[IntelligenceSubmission, ...]:
    """Reserve providers once, and publish only after their reservations commit."""
    if connection.vendor != "postgresql" or not connection.features.supports_partial_indexes:
        raise ManualSyncUnavailable(
            "The database cannot enforce manual synchronization reservations."
        )
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    with transaction.atomic(durable=True):
        _lock_administrator(actor_id)
        run = (
            WorkflowRun.objects.select_for_update()
            .select_related("version__workflow")
            .get(pk=run_id)
        )
        state = _get_claim(run, step_id, token)
        definition = WorkflowDefinition.model_validate(run.version.definition)
        spec = next(step for step in definition.steps if step.id == step_id)
        if not isinstance(spec, IntelligenceStep):
            raise ValidationError("The workflow step is not an intelligence synchronization.")
        if spec.provider is not None and spec.provider not in SUPPORTED_PROVIDERS:
            raise ValidationError("This intelligence provider is not yet supported in workflows.")
        project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
        if project.archived:
            raise PermissionDenied("The workflow project is archived.")
        providers = (spec.provider,) if spec.provider is not None else tuple(PROVIDER_TASKS)
        previous = list(
            WorkflowIntelligenceAttempt.objects.filter(step=state, number=state.attempts).order_by(
                "pk"
            )
        )
        if previous:
            results = tuple(_submission(attempt) for attempt in previous)
            return results[0] if spec.provider is not None else results
        if not workflow_action_allowed(run, "sync_intelligence"):
            raise PermissionDenied("Workflow intelligence authorization was revoked.")
        reservations = _reserve_manual_sync(
            actor_id=actor_id,
            channel=ManualSyncAuditEntry.Channel.WORKFLOW,
            providers=providers,
        )
        attempts = []
        for provider, reservation, duplicate in reservations:
            if duplicate and provider in CHAINED_PROVIDERS:
                reservation = None
            attempts.append(
                WorkflowIntelligenceAttempt.objects.create(
                    step=state,
                    number=state.attempts,
                    provider=provider,
                    reservation=reservation,
                    duplicate=duplicate,
                    current_task_id=(
                        reservation.task_id if reservation is not None and not duplicate else None
                    ),
                )
            )
    _dispatch_manual_sync(reservations)
    results = tuple(_submission(attempt) for attempt in attempts)
    return results[0] if spec.provider is not None else results


@transaction.atomic
def reconcile_intelligence_step(
    *, run_id: int, step_id: str, token: UUID
) -> Literal["waiting", "retrying", "completed"]:
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version__workflow").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    if project.archived:
        raise PermissionDenied("The workflow project is archived.")
    definition = WorkflowDefinition.model_validate(run.version.definition)
    spec = next(step for step in definition.steps if step.id == step_id)
    if not isinstance(spec, IntelligenceStep):
        raise ValidationError("The workflow step is not an intelligence synchronization.")
    attempts = list(
        WorkflowIntelligenceAttempt.objects.filter(step=state, number=state.attempts).order_by("pk")
    )
    expected = 1 if spec.provider is not None else len(PROVIDER_TASKS)
    if len(attempts) != expected:
        raise ValidationError("The intelligence reservations are incomplete.")
    outcomes: list[StepOutcome] = []
    for attempt in attempts:
        if attempt.reservation_id is None:
            outcomes.append("retryable_failure")
            continue
        reservation = ManualSyncRequest.objects.select_for_update().get(pk=attempt.reservation_id)
        if reservation.status in ACTIVE_STATUSES:
            return "waiting"
        if reservation.delivery_error == "followup_delivery_pending":
            return "waiting"
        if reservation.delivery_error:
            outcomes.append("uncertain")
        elif reservation.status == ManualSyncRequest.Status.SUCCEEDED:
            outcomes.append("succeeded")
        elif reservation.status == ManualSyncRequest.Status.FAILED:
            outcomes.append("retryable_failure")
        elif reservation.status == ManualSyncRequest.Status.PARTIAL:
            outcomes.append("failed")
        else:
            raise ValidationError("The intelligence synchronization has an unknown status.")
    outcome: StepOutcome
    if "uncertain" in outcomes:
        outcome = "uncertain"
    elif "failed" in outcomes:
        outcome = "failed"
    elif "retryable_failure" in outcomes:
        outcome = "retryable_failure" if len(outcomes) == 1 else "failed"
    else:
        outcome = "succeeded"
    _settle_step(run, state, definition, outcome)
    return "retrying" if state.status == WorkflowStepRun.Status.PENDING else "completed"


def workflow_reservation_task_id(task_id: UUID) -> UUID:
    root = (
        WorkflowIntelligenceDelivery.objects.filter(task_id=task_id)
        .values_list("attempt__reservation__task_id", flat=True)
        .first()
    )
    return root if root is not None else task_id


def advance_intelligence_delivery(task_id: UUID, child_id: UUID) -> None:
    """Persist a workflow continuation before its broker publication."""
    root_id = workflow_reservation_task_id(task_id)
    owner = WorkflowIntelligenceAttempt.objects.filter(
        reservation__task_id=root_id, duplicate=False
    ).first()
    if owner is None:
        return
    if owner.reservation_id is None:
        raise ValidationError("The intelligence reservation is missing.")
    if owner.current_task_id != task_id:
        raise ValidationError("The intelligence delivery is no longer current.")
    WorkflowIntelligenceDelivery.objects.create(attempt=owner, task_id=child_id)
    owner.current_task_id = child_id
    owner.save(update_fields=["current_task_id"])
    ManualSyncRequest.objects.filter(pk=owner.reservation_id).update(
        status=ManualSyncRequest.Status.QUEUED,
        attempt=0,
        claim_token=None,
        updated_at=timezone.now(),
    )


def authorize_intelligence_task(task_id: str, provider: str | None = None) -> bool:
    """Revalidate the owning workflow before a queued provider task starts."""
    try:
        task_uuid = UUID(task_id)
    except ValueError:
        return True
    root_id = workflow_reservation_task_id(task_uuid)
    owner = (
        WorkflowIntelligenceAttempt.objects.filter(reservation__task_id=root_id, duplicate=False)
        .values(
            "step_id",
            "step__run_id",
            "step__run__requested_by_id",
            "number",
            "reservation_id",
            "current_task_id",
            "provider",
        )
        .first()
    )
    if owner is None:
        return True
    if (owner["current_task_id"] or root_id) != task_uuid or (
        provider is not None and owner["provider"] != provider
    ):
        return False
    with transaction.atomic():
        ConfigurationState.objects.select_for_update().get(pk=1)
        authorized = (
            get_user_model()
            .objects.select_for_update()
            .filter(pk=owner["step__run__requested_by_id"], is_active=True, is_superuser=True)
            .exists()
        )
        run = (
            WorkflowRun.objects.select_for_update()
            .select_related("version__workflow")
            .get(pk=owner["step__run_id"])
        )
        state = WorkflowStepRun.objects.get(pk=owner["step_id"], run=run)
        project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
        authorized = (
            authorized
            and not project.archived
            and workflow_action_allowed(run, "sync_intelligence")
            and run.status == WorkflowRun.Status.RUNNING
            and state.status == WorkflowStepRun.Status.RUNNING
            and state.claim_token is not None
            and state.attempts == owner["number"]
        )
        if not authorized:
            ManualSyncRequest.objects.filter(
                pk=owner["reservation_id"],
                status__in=[
                    ManualSyncRequest.Status.DISPATCHING,
                    ManualSyncRequest.Status.QUEUED,
                    ManualSyncRequest.Status.UNCERTAIN,
                    ManualSyncRequest.Status.RETRYING,
                ],
            ).update(
                status=ManualSyncRequest.Status.UNCERTAIN,
                delivery_error="workflow_authorization_revoked",
                updated_at=timezone.now(),
            )
        return authorized
