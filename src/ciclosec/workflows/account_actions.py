"""Create a workflow account atomically with its claim and audit."""

from uuid import UUID

from django.contrib.admin.models import CHANGE
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from rest_framework.exceptions import ValidationError as AccountValidationError

from ciclosec.assets.models import Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.project import account_services
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.definitions import CreateUserStep, SetUserActiveStep, WorkflowDefinition
from ciclosec.workflows.execution import _get_claim, _settle_step
from ciclosec.workflows.models import WorkflowRun
from ciclosec.workflows.services import _audit


@transaction.atomic
def create_user_step(*, run_id: int, step_id: str, token: UUID) -> None:
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version__workflow").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    definition = WorkflowDefinition.model_validate(run.version.definition)
    spec = next(step for step in definition.steps if step.id == step_id)
    if not isinstance(spec, CreateUserStep):
        raise ValidationError("The workflow step is not account creation.")
    if not workflow_action_allowed(run, "create_user"):
        raise PermissionDenied("Workflow account authorization was revoked.")
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    if project.archived:
        raise PermissionDenied("The workflow project is archived.")
    try:
        account = account_services.create_account(
            actor_id,
            {"username": spec.username, "usable_password": False, "confirm": True},
            "WORKFLOW",
        )
        if spec.role != "standard":
            account_services.update_account(
                actor_id,
                account["id"],
                {
                    "is_staff": True,
                    "is_superuser": spec.role == "superuser",
                    "confirm": True,
                },
                "WORKFLOW",
            )
    except AccountValidationError:
        raise ValidationError("Workflow account creation failed validation.") from None
    _audit(actor_id, state, CHANGE, message=f"Workflow created account #{account['id']}")
    _settle_step(run, state, definition, "succeeded")


@transaction.atomic
def set_user_active_step(*, run_id: int, step_id: str, token: UUID) -> None:
    actor_id = WorkflowRun.objects.values_list("requested_by_id", flat=True).get(pk=run_id)
    _lock_administrator(actor_id)
    run = WorkflowRun.objects.select_for_update().select_related("version__workflow").get(pk=run_id)
    state = _get_claim(run, step_id, token)
    definition = WorkflowDefinition.model_validate(run.version.definition)
    spec = next(step for step in definition.steps if step.id == step_id)
    if not isinstance(spec, SetUserActiveStep):
        raise ValidationError("The workflow step is not account management.")
    if not workflow_action_allowed(run, "set_user_active"):
        raise PermissionDenied("Workflow account authorization was revoked.")
    project = Project.objects.select_for_update().get(pk=run.version.workflow.project_id)
    if project.archived:
        raise PermissionDenied("The workflow project is archived.")
    if spec.user_id == actor_id and not spec.active:
        raise PermissionDenied("The workflow cannot deactivate its requesting administrator.")
    try:
        account_services.update_account(
            actor_id, spec.user_id, {"is_active": spec.active, "confirm": True}, "WORKFLOW"
        )
    except AccountValidationError:
        raise ValidationError("Workflow account management failed validation.") from None
    _audit(actor_id, state, CHANGE, message=f"Workflow updated account #{spec.user_id}")
    _settle_step(run, state, definition, "succeeded")
