"""Administrator-only management of workflow drafts and CI approvals."""

import uuid
from datetime import timedelta

from django.conf import settings
from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models, transaction
from django.utils import timezone
from pydantic import ValidationError as DefinitionValidationError

from ciclosec.assets.models import Asset, CIIdentity, Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.scans.models import ScanRun
from ciclosec.workflows.definitions import (
    CreateUserStep,
    PolicyStep,
    ReportStep,
    ScanStep,
    SecretStep,
    SetUserActiveStep,
    WorkflowDefinition,
)
from ciclosec.workflows.models import Workflow, WorkflowApproval, WorkflowVersion


def _audit(
    actor_id: int, obj: models.Model, action: int, *, message: str = "Workflow administration"
) -> None:
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(obj),
        object_id=str(obj.pk),
        object_repr=f"{obj._meta.label} #{obj.pk}",
        action_flag=action,
        change_message=message,
    )


def _validate_definition(definition: dict[str, object], project_id: int) -> WorkflowDefinition:
    try:
        validated = WorkflowDefinition.model_validate(definition)
    except DefinitionValidationError:
        raise ValidationError({"definition": "The workflow definition is invalid."}) from None
    for step in validated.steps:
        if isinstance(step, ScanStep) and step.credential_secret_provider is not None:
            asset = Asset.objects.filter(
                pk=step.asset_id, project_id=project_id
            ).only("kind").first()
            if asset is None or asset.kind != Asset.Kind.REPOSITORY:
                raise ValidationError(
                    {"definition": "Secret-backed credentials require a repository asset."}
                )
            try:
                from ciclosec.workflows.secret_actions import validate_secret_reference

                validate_secret_reference(
                    step.credential_secret_provider, step.credential_secret_name or ""
                )
            except (PermissionDenied, ValidationError):
                raise ValidationError(
                    {"definition": "The repository secret source is unavailable."}
                ) from None
        if isinstance(step, SecretStep):
            config = settings.CICLOSEC_CONFIG.workflow_secrets
            if step.provider == "environment":
                raise ValidationError(
                    {"definition": "Environment variables cannot be destinations."}
                )
            if step.provider not in config.providers:
                raise ValidationError({"definition": "A workflow secret provider is disabled."})
            if step.source_provider not in (None, "environment") and (
                step.source_provider not in config.providers
            ):
                raise ValidationError({"definition": "A workflow secret source is disabled."})
            if step.environment_variable is not None and (
                step.environment_variable not in config.allowed_environment_names
            ):
                raise ValidationError(
                    {"definition": "The environment secret source is not allowed."}
                )
            if step.source_provider == "environment" and (
                step.source_name not in config.allowed_environment_names
            ):
                raise ValidationError(
                    {"definition": "The environment secret source is not allowed."}
                )
        if isinstance(step, SetUserActiveStep):
            if not get_user_model().objects.filter(pk=step.user_id).exists():
                raise ValidationError({"definition": "A workflow account does not exist."})
        asset_id = step.asset_id if isinstance(step, (ScanStep, ReportStep)) else None
        if (
            asset_id is not None
            and not Asset.objects.filter(pk=asset_id, project_id=project_id).exists()
        ):
            raise ValidationError({"definition": "A workflow asset is outside the project."})
        if isinstance(step, (ReportStep, PolicyStep)) and step.scan_id is not None:
            if not ScanRun.objects.filter(pk=step.scan_id, asset__project_id=project_id).exists():
                raise ValidationError({"definition": "A workflow scan is outside the project."})
    return validated


@transaction.atomic
def save_workflow(
    *,
    actor_id: int,
    project_id: int,
    alias: str,
    name: str,
    definition: dict[str, object],
    workflow_id: int | None = None,
    expected_revision: int | None = None,
) -> Workflow:
    _lock_administrator(actor_id)
    project = Project.objects.select_for_update().get(pk=project_id)
    if project.archived:
        raise ValidationError({"project": "The project is archived."})
    validated = _validate_definition(definition, project_id)
    if workflow_id is None:
        workflow = Workflow(project=project, created_by_id=actor_id)
    else:
        workflow = Workflow.objects.select_for_update().get(pk=workflow_id, project=project)
        if expected_revision is not None and workflow.revision != expected_revision:
            raise ValidationError({"version": "The workflow was modified; reload before saving."})
        workflow.revision += 1
    workflow.alias = alias.strip()
    workflow.name = name.strip()
    workflow.full_clean()
    workflow.save()
    version = WorkflowVersion.objects.create(
        workflow=workflow,
        number=workflow.revision,
        definition=validated.model_dump(mode="json"),
        created_by_id=actor_id,
    )
    _audit(actor_id, workflow, ADDITION if workflow_id is None else CHANGE)
    _audit(actor_id, version, ADDITION)
    return workflow


@transaction.atomic
def configure_workflow_schedule(
    *, actor_id: int, workflow_id: int, interval_minutes: int | None
) -> Workflow:
    _lock_administrator(actor_id)
    workflow = Workflow.objects.select_for_update().select_related("project").get(pk=workflow_id)
    if interval_minutes is not None:
        if type(interval_minutes) is not int or not 5 <= interval_minutes <= 10080:
            raise ValidationError({"schedule": "Use a recurrence from 5 to 10080 minutes."})
        if workflow.project.archived:
            raise ValidationError({"schedule": "Archived projects cannot run scheduled workflows."})
        version = WorkflowVersion.objects.get(workflow=workflow, number=workflow.revision)
        definition = _validate_definition(version.definition, workflow.project_id)
        if any(
            isinstance(step, SecretStep)
            and step.operation == "set"
            and step.input_key is not None
            for step in definition.steps
        ):
            raise ValidationError(
                {"schedule": "Scheduled workflows cannot require ephemeral secret inputs."}
            )
        workflow.schedule_interval_minutes = interval_minutes
        workflow.schedule_revision = workflow.revision
        workflow.next_scheduled_at = timezone.now() + timedelta(minutes=interval_minutes)
        workflow.last_schedule_status = ""
    else:
        workflow.schedule_interval_minutes = None
        workflow.schedule_revision = None
        workflow.next_scheduled_at = None
        workflow.last_schedule_status = ""
    workflow.save(
        update_fields=[
            "schedule_interval_minutes",
            "schedule_revision",
            "next_scheduled_at",
            "last_schedule_status",
            "updated_at",
        ]
    )
    _audit(actor_id, workflow, CHANGE, message="Workflow schedule changed")
    return workflow


@transaction.atomic
def approve_ci_workflow(
    *, actor_id: int, version_id: int, identity_id: uuid.UUID
) -> WorkflowApproval:
    _lock_administrator(actor_id)
    version = WorkflowVersion.objects.select_related("workflow").get(pk=version_id)
    workflow = Workflow.objects.select_for_update().get(pk=version.workflow_id)
    identity = CIIdentity.objects.select_for_update().select_related("project").get(pk=identity_id)
    if version.number != workflow.revision:
        raise ValidationError({"version": "Only the current workflow version can be approved."})
    if (
        identity.project_id != workflow.project_id
        or not identity.can_execute_workflows
        or identity.project.archived
        or identity.revoked_at is not None
        or identity.expires_at <= timezone.now()
    ):
        raise PermissionDenied("The CI identity is not eligible for this workflow.")
    definition = WorkflowDefinition.model_validate(version.definition)
    if any(isinstance(step, CreateUserStep) for step in definition.steps):
        if not identity.can_create_workflow_users:
            raise PermissionDenied("The CI identity cannot create workflow users.")
    if any(isinstance(step, SetUserActiveStep) for step in definition.steps):
        if not identity.can_manage_workflow_users:
            raise PermissionDenied("The CI identity cannot manage workflow users.")
    if any(isinstance(step, SecretStep) for step in definition.steps):
        if not identity.can_manage_workflow_secrets:
            raise PermissionDenied("The CI identity cannot manage workflow secrets.")
    if any(isinstance(step, PolicyStep) for step in definition.steps):
        if not identity.can_evaluate_policy:
            raise PermissionDenied("The CI identity cannot evaluate policies.")
    approval, created = WorkflowApproval.objects.get_or_create(
        version=version,
        identity=identity,
        identity_revision=identity.credential_revision,
        approved_by_id=actor_id,
    )
    if created:
        _audit(actor_id, approval, ADDITION)
    return approval
