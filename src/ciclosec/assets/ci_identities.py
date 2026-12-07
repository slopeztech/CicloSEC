"""Project-scoped pipeline credentials, independent of Django user sessions."""

import hashlib
import hmac
import re
import secrets
import uuid
from datetime import datetime
from typing import Literal

from django.contrib.admin.models import ADDITION, CHANGE
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection, transaction
from django.utils import timezone

from ciclosec.assets.models import CIIdentity, Project
from ciclosec.assets.portfolio import _audit, _lock_administrator
from ciclosec.common.models import ConfigurationState

CIAction = Literal[
    "import_sbom", "import_vex", "export_sbom", "evaluate_policy", "execute_workflow"
]
_TOKEN = re.compile(r"csec_([0-9a-f]{32})_([A-Za-z0-9_-]{43})\Z")


def _new_secret(identity_id: uuid.UUID) -> tuple[str, str]:
    token = f"csec_{identity_id.hex}_{secrets.token_urlsafe(32)}"
    return token, hashlib.sha256(token.encode("ascii")).hexdigest()


def _validate_expiry(expires_at: datetime) -> None:
    if timezone.is_naive(expires_at) or expires_at <= timezone.now():
        raise ValidationError({"expires_at": "A future timezone-aware expiration is required."})


@transaction.atomic
def create_ci_identity(
    *,
    actor_id: int,
    project_id: int,
    name: str,
    expires_at: datetime,
    can_import_sbom: bool,
    can_export_sbom: bool,
    can_evaluate_policy: bool = False,
    can_import_vex: bool = False,
    can_execute_workflows: bool = False,
    can_create_workflow_users: bool = False,
    can_manage_workflow_users: bool = False,
    can_manage_workflow_secrets: bool = False,
) -> tuple[CIIdentity, str]:
    _lock_administrator(actor_id)
    _validate_expiry(expires_at)
    if can_create_workflow_users and not can_execute_workflows:
        raise ValidationError({"permissions": "Account creation requires workflow execution."})
    if can_manage_workflow_users and not can_execute_workflows:
        raise ValidationError({"permissions": "Account management requires workflow execution."})
    if can_manage_workflow_secrets and not can_execute_workflows:
        raise ValidationError({"permissions": "Secret management requires workflow execution."})
    if not (
        can_import_sbom
        or can_import_vex
        or can_export_sbom
        or can_evaluate_policy
        or can_execute_workflows
    ):
        raise ValidationError({"permissions": "At least one CI permission is required."})
    project = Project.objects.get(pk=project_id)
    if project.archived:
        raise ValidationError({"project": "The project is archived."})
    identity = CIIdentity(
        project=project,
        created_by_id=actor_id,
        name=name.strip(),
        expires_at=expires_at,
        can_import_sbom=can_import_sbom,
        can_export_sbom=can_export_sbom,
        can_import_vex=can_import_vex,
        can_evaluate_policy=can_evaluate_policy,
        can_execute_workflows=can_execute_workflows,
        can_create_workflow_users=can_create_workflow_users,
        can_manage_workflow_users=can_manage_workflow_users,
        can_manage_workflow_secrets=can_manage_workflow_secrets,
    )
    token, identity.secret_sha256 = _new_secret(identity.pk)
    identity.full_clean()
    identity.save()
    _audit(actor_id, identity, ADDITION, "API")
    return identity, token


@transaction.atomic
def rotate_ci_identity(*, actor_id: int, identity_id: uuid.UUID, expires_at: datetime) -> str:
    _lock_administrator(actor_id)
    _validate_expiry(expires_at)
    identity = CIIdentity.objects.select_for_update().get(pk=identity_id)
    if identity.revoked_at is not None:
        raise ValidationError({"identity": "A revoked identity cannot be rotated."})
    if identity.project.archived:
        raise ValidationError({"project": "The project is archived."})
    token, identity.secret_sha256 = _new_secret(identity.pk)
    identity.expires_at = expires_at
    identity.credential_revision += 1
    identity.save(update_fields=["secret_sha256", "expires_at", "credential_revision"])
    _audit(actor_id, identity, CHANGE, "API")
    return token


@transaction.atomic
def revoke_ci_identity(*, actor_id: int, identity_id: uuid.UUID) -> None:
    _lock_administrator(actor_id)
    identity = CIIdentity.objects.select_for_update().get(pk=identity_id)
    if identity.revoked_at is None:
        identity.revoked_at = timezone.now()
        identity.save(update_fields=["revoked_at"])
        _audit(actor_id, identity, CHANGE, "API")


def authenticate_ci_identity(token: str, project_id: int, action: CIAction) -> CIIdentity:
    """Authenticate and hold revocation locks for the caller's entire transaction."""
    if not connection.in_atomic_block:
        raise transaction.TransactionManagementError("An enclosing transaction is required.")
    match = _TOKEN.fullmatch(token)
    if match is None:
        raise PermissionDenied("Invalid or unauthorized CI credential.")
    identity = lock_ci_identity(uuid.UUID(hex=match.group(1)), project_id, action)
    if not hmac.compare_digest(
        hashlib.sha256(token.encode("ascii")).hexdigest(), identity.secret_sha256
    ):
        raise PermissionDenied("Invalid or unauthorized CI credential.")
    return identity


def lock_ci_identity(
    identity_id: uuid.UUID,
    project_id: int,
    action: CIAction,
    *,
    revision: int | None = None,
) -> CIIdentity:
    """Revalidate a previously authenticated identity for an accepted job."""
    if not connection.in_atomic_block:
        raise transaction.TransactionManagementError("An enclosing transaction is required.")
    ConfigurationState.objects.select_for_update().get(pk=1)
    identity = (
        CIIdentity.objects.select_for_update()
        .select_related("project")
        .filter(pk=identity_id)
        .first()
    )
    if (
        identity is None
        or identity.revoked_at is not None
        or identity.expires_at <= timezone.now()
        or (revision is not None and revision != identity.credential_revision)
        or identity.project_id != project_id
        or identity.project.archived
        or (action == "import_sbom" and not identity.can_import_sbom)
        or (action == "import_vex" and not identity.can_import_vex)
        or (action == "export_sbom" and not identity.can_export_sbom)
        or (action == "evaluate_policy" and not identity.can_evaluate_policy)
        or (action == "execute_workflow" and not identity.can_execute_workflows)
        or action
        not in ("import_sbom", "import_vex", "export_sbom", "evaluate_policy", "execute_workflow")
    ):
        raise PermissionDenied("Invalid or unauthorized CI credential.")
    return identity
