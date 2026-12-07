"""Durable scheduling primitives; action dispatch is intentionally not exposed yet."""

from dataclasses import dataclass
from typing import Literal
from uuid import UUID, uuid4

from django.contrib.admin.models import ADDITION, CHANGE
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.models import Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.workflows.authorization import workflow_action_allowed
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
from ciclosec.workflows.models import Workflow, WorkflowRun, WorkflowStepRun, WorkflowVersion
from ciclosec.workflows.services import _audit, _validate_definition


@dataclass(frozen=True)
class StepClaim:
    step_id: str
    token: UUID


StepOutcome = Literal["succeeded", "failed", "retryable_failure", "uncertain"]


@transaction.atomic
def create_run(
    *,
    actor_id: int,
    workflow_id: int,
    expected_revision: int | None = None,
    channel: Literal["internal", "mcp", "scheduled"] = "internal",
    version_number: int | None = None,
    secret_values: object = None,
) -> WorkflowRun:
    """Create an administrator-requested run for the current validated version."""
    _lock_administrator(actor_id)
    workflow = Workflow.objects.select_for_update().get(pk=workflow_id)
    if expected_revision is not None and workflow.revision != expected_revision:
        raise ValidationError("The workflow was modified; reload before running it.")
    project = Project.objects.select_for_update().get(pk=workflow.project_id)
    if project.archived:
        raise ValidationError({"project": "The project is archived."})
    if version_number is not None and (
        type(version_number) is not int or channel != "scheduled"
    ):
        raise ValueError("Pinned workflow versions are only available to scheduled runs.")
    if channel == "scheduled" and (
        version_number is None
        or workflow.schedule_interval_minutes is None
        or workflow.schedule_revision != version_number
    ):
        raise ValidationError("The scheduled workflow version is no longer authorized.")
    version = WorkflowVersion.objects.get(
        workflow=workflow,
        number=version_number if version_number is not None else workflow.revision,
    )
    definition = _validate_definition(version.definition, project.pk)
    if channel not in WorkflowRun.Channel.values:
        raise ValueError("Invalid workflow channel.")
    run = WorkflowRun(version=version, requested_by_id=actor_id, channel=channel)
    if any(not workflow_action_allowed(run, step.action) for step in definition.steps):
        raise PermissionDenied("A workflow action is not authorized for this channel.")
    run.save()
    WorkflowStepRun.objects.bulk_create(
        [WorkflowStepRun(run=run, step_id=step.id) for step in definition.steps]
    )
    from ciclosec.workflows.secret_actions import store_secret_inputs, validate_secret_inputs

    secret_inputs = validate_secret_inputs(definition, secret_values)
    store_secret_inputs(run_id=run.pk, values=secret_inputs)
    _audit(actor_id, run, ADDITION)
    return run


def _advance(run: WorkflowRun, definition: WorkflowDefinition) -> None:
    steps = {step.step_id: step for step in run.steps.all()}
    definitions = {step.id: step for step in definition.steps}
    abort = any(
        step.status == WorkflowStepRun.Status.UNCERTAIN
        or (
            step.status == WorkflowStepRun.Status.FAILED
            and not definitions[step.step_id].continue_on_error
        )
        for step in steps.values()
    )
    changed = True
    while changed:
        changed = False
        for step_id, state in steps.items():
            if state.status != WorkflowStepRun.Status.PENDING:
                continue
            spec = definitions[step_id]
            dependency_states = [steps[dependency].status for dependency in spec.depends_on]
            if abort or WorkflowStepRun.Status.SKIPPED in dependency_states:
                state.status = WorkflowStepRun.Status.SKIPPED
            elif any(
                status in (WorkflowStepRun.Status.PENDING, WorkflowStepRun.Status.RUNNING)
                for status in dependency_states
            ):
                continue
            elif spec.condition is not None:
                condition = steps[spec.condition.step].status
                if condition in (WorkflowStepRun.Status.PENDING, WorkflowStepRun.Status.RUNNING):
                    continue
                if condition != spec.condition.status:
                    state.status = WorkflowStepRun.Status.SKIPPED
            if state.status == WorkflowStepRun.Status.SKIPPED:
                state.finished_at = timezone.now()
                state.save(update_fields=["status", "finished_at"])
                changed = True

    if any(
        step.status in (WorkflowStepRun.Status.PENDING, WorkflowStepRun.Status.RUNNING)
        for step in steps.values()
    ):
        return
    if any(step.status == WorkflowStepRun.Status.UNCERTAIN for step in steps.values()):
        run.status = WorkflowRun.Status.UNCERTAIN
    elif any(step.status == WorkflowStepRun.Status.FAILED for step in steps.values()):
        run.status = WorkflowRun.Status.FAILED
    else:
        run.status = WorkflowRun.Status.SUCCEEDED
    run.finished_at = timezone.now()
    run.save(update_fields=["status", "finished_at"])


@transaction.atomic
def claim_ready_steps(*, run_id: int, limit: int = 1) -> list[StepClaim]:
    """Claim ready steps once; callers must reauthorize before any external action."""
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("The claim limit must be between 1 and 50.")
    run = WorkflowRun.objects.select_for_update().select_related("version").get(pk=run_id)
    if run.status != WorkflowRun.Status.RUNNING:
        return []
    definition = WorkflowDefinition.model_validate(run.version.definition)
    _advance(run, definition)
    if run.status != WorkflowRun.Status.RUNNING:
        return []
    steps = {step.step_id: step for step in run.steps.all()}
    claims: list[StepClaim] = []
    for spec in definition.steps:
        state = steps[spec.id]
        if state.status != WorkflowStepRun.Status.PENDING:
            continue
        if any(
            steps[dependency].status
            not in (WorkflowStepRun.Status.SUCCEEDED, WorkflowStepRun.Status.FAILED)
            for dependency in spec.depends_on
        ):
            continue
        if (
            spec.condition is not None
            and steps[spec.condition.step].status != spec.condition.status
        ):
            continue
        state.status = WorkflowStepRun.Status.RUNNING
        state.attempts += 1
        state.claim_token = uuid4()
        state.save(update_fields=["status", "attempts", "claim_token"])
        claims.append(StepClaim(step_id=state.step_id, token=state.claim_token))
        if len(claims) == limit:
            break
    return claims


@transaction.atomic
def complete_step(*, run_id: int, step_id: str, token: UUID, outcome: StepOutcome) -> None:
    """Settle a claim; only confirmed retryable failures may be repeated."""
    if outcome not in ("succeeded", "failed", "retryable_failure", "uncertain"):
        raise ValueError("Invalid workflow step outcome.")
    run = WorkflowRun.objects.select_for_update().select_related("version").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    definition = WorkflowDefinition.model_validate(run.version.definition)
    spec = next(step for step in definition.steps if step.id == step_id)
    if isinstance(spec, ScanStep) and (
        outcome != "failed" or state.scan_attempts.filter(number=state.attempts).exists()
    ):
        raise ValidationError("A scan step must be settled from its recorded scan.")
    if isinstance(spec, ReportStep) and outcome != "failed":
        raise ValidationError("A report step must be settled by report generation.")
    if isinstance(spec, CreateUserStep) and outcome != "failed":
        raise ValidationError("An account step must be settled by account creation.")
    if isinstance(spec, SetUserActiveStep) and outcome != "failed":
        raise ValidationError("An account step must be settled by account management.")
    if isinstance(spec, SecretStep) and outcome != "failed":
        raise ValidationError("A secret step must be settled by its secret operation.")
    if isinstance(spec, PolicyStep) and outcome != "failed":
        raise ValidationError("A policy step must be settled by policy evaluation.")
    if isinstance(spec, IntelligenceStep) and (
        outcome != "failed" or state.intelligence_attempts.filter(number=state.attempts).exists()
    ):
        raise ValidationError("An intelligence step must be settled from its reservation.")
    _settle_step(run, state, definition, outcome)


def _get_claim(run: WorkflowRun, step_id: str, token: UUID) -> WorkflowStepRun:
    state = run.steps.get(step_id=step_id)
    if run.status != WorkflowRun.Status.RUNNING or (
        state.status != WorkflowStepRun.Status.RUNNING or state.claim_token != token
    ):
        raise ValidationError("The workflow step claim is stale.")
    return state


def _settle_step(
    run: WorkflowRun,
    state: WorkflowStepRun,
    definition: WorkflowDefinition,
    outcome: StepOutcome,
) -> None:
    spec = next(step for step in definition.steps if step.id == state.step_id)
    if outcome == "retryable_failure" and state.attempts <= spec.retries:
        state.status = WorkflowStepRun.Status.PENDING
    else:
        state.status = WorkflowStepRun.Status.FAILED if outcome == "retryable_failure" else outcome
        state.finished_at = timezone.now()
    state.claim_token = None
    state.save(update_fields=["status", "claim_token", "finished_at"])
    _advance(run, definition)


@transaction.atomic
def mark_step_uncertain(*, actor_id: int, run_id: int, step_id: str) -> None:
    """Stop a lost claim without assuming its external effects did not occur."""
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version").get(pk=run_id)
    state = run.steps.get(step_id=step_id)
    if run.status != WorkflowRun.Status.RUNNING or state.status != WorkflowStepRun.Status.RUNNING:
        raise ValidationError("The workflow step is not running.")
    state.status = WorkflowStepRun.Status.UNCERTAIN
    state.claim_token = None
    state.finished_at = timezone.now()
    state.save(update_fields=["status", "claim_token", "finished_at"])
    _audit(actor_id, state, CHANGE)
    _advance(run, WorkflowDefinition.model_validate(run.version.definition))
