"""Version-approved, idempotent CI workflow execution."""

import hashlib
import re

from django.contrib.admin.models import ADDITION
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction

from ciclosec.assets.ci_identities import authenticate_ci_identity
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.workflows.authorization import workflow_action_allowed
from ciclosec.workflows.models import (
    Workflow,
    WorkflowApproval,
    WorkflowRun,
    WorkflowStepRun,
    WorkflowVersion,
)
from ciclosec.workflows.services import _audit, _validate_definition

_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class WorkflowKeyConflict(ValueError):
    """An idempotency key already belongs to a different workflow version."""


@transaction.atomic
def create_ci_run(
    *,
    token: str,
    project_id: int,
    alias: str,
    idempotency_key: str,
    secret_values: dict[str, str] | None = None,
) -> WorkflowRun:
    if not _KEY.fullmatch(idempotency_key):
        raise ValidationError("A valid idempotency key is required.")
    identity = authenticate_ci_identity(token, project_id, "execute_workflow")
    workflow = Workflow.objects.select_for_update().get(alias=alias, project_id=project_id)
    key_hash = hashlib.sha256(idempotency_key.encode("ascii")).hexdigest()
    existing = (
        WorkflowRun.objects.filter(ci_identity=identity, ci_idempotency_key_sha256=key_hash)
        .select_related("version__workflow")
        .first()
    )
    if existing is not None:
        if (
            existing.version.workflow_id != workflow.pk
            or existing.version.number != workflow.revision
            or existing.ci_credential_revision != identity.credential_revision
        ):
            raise WorkflowKeyConflict("The idempotency key was already used.")
        return existing
    version = WorkflowVersion.objects.get(workflow=workflow, number=workflow.revision)
    approval = (
        WorkflowApproval.objects.select_for_update()
        .filter(
            version=version,
            identity=identity,
            identity_revision=identity.credential_revision,
            approved_by__is_active=True,
            approved_by__is_superuser=True,
        )
        .order_by("pk")
        .first()
    )
    if approval is None:
        raise PermissionDenied("The CI identity has no current workflow approval.")
    _lock_administrator(approval.approved_by_id)
    definition = _validate_definition(version.definition, project_id)
    from ciclosec.workflows.secret_actions import store_secret_inputs, validate_secret_inputs

    secret_inputs = validate_secret_inputs(definition, secret_values)
    run = WorkflowRun(
        version=version,
        requested_by_id=approval.approved_by_id,
        channel=WorkflowRun.Channel.CI,
        ci_identity=identity,
        ci_approval=approval,
        ci_credential_revision=identity.credential_revision,
        ci_idempotency_key_sha256=key_hash,
    )
    if any(not workflow_action_allowed(run, step.action) for step in definition.steps):
        raise PermissionDenied("The CI workflow authorization was revoked.")
    run.save()
    WorkflowStepRun.objects.bulk_create(
        [WorkflowStepRun(run=run, step_id=step.id) for step in definition.steps]
    )
    store_secret_inputs(run_id=run.pk, values=secret_inputs)
    _audit(
        approval.approved_by_id,
        run,
        ADDITION,
        message=f"Workflow requested by CI identity #{identity.pk}",
    )
    return run
