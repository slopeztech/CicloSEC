"""Project-aware access scopes shared by HTTP, UI, reports, and MCP."""

from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar, Token
from typing import Literal

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractUser
from django.db import connection, transaction
from django.db.models import Q, QuerySet

from ciclosec.assets.models import Asset, Project, ProjectGroupGrant
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import get_effective_config
from ciclosec.findings.models import Finding
from ciclosec.scans.models import ScanRun

ProjectPermission = Literal["read", "operate", "export_sbom", "export_vex"]
_project_actor_id: ContextVar[int | None] = ContextVar("ciclosec_project_actor_id", default=None)


@contextmanager
def project_actor(actor_id: int) -> Iterator[None]:
    token: Token[int | None] = _project_actor_id.set(actor_id)
    try:
        yield
    finally:
        _project_actor_id.reset(token)


def current_project_actor_id() -> int | None:
    return _project_actor_id.get()


def project_isolation_enabled() -> bool:
    return get_effective_config().access.project_isolation_enabled


def _lock_access_state(actor_id: int) -> AbstractUser:
    if not connection.in_atomic_block:
        raise transaction.TransactionManagementError("An enclosing transaction is required.")
    ConfigurationState.objects.select_for_update().get(pk=1)
    actor = get_user_model().objects.select_for_update().filter(
        pk=actor_id, is_active=True
    ).first()
    if actor is None:
        raise PermissionError("An active account is required.")
    return actor


def _project_ids_for_permission(actor_id: int, permission: ProjectPermission) -> set[int]:
    """Return granted projects and all descendants without scanning unrelated projects."""
    grants = ProjectGroupGrant.objects.filter(group__user__pk=actor_id)
    if permission == "read":
        grants = grants.filter(Q(can_read=True) | Q(can_operate=True))
    else:
        grants = grants.filter(**{f"can_{permission}": True})
    frontier = set(grants.values_list("project_id", flat=True))
    visible = set(frontier)
    while frontier:
        children = set(
            Project.objects.filter(parent_id__in=frontier).values_list("pk", flat=True)
        )
        frontier = children - visible
        visible.update(frontier)
    return visible


def project_ids_for_actor(
    actor_id: int | None, permission: ProjectPermission = "read",
) -> set[int] | None:
    """Return a project allowlist, or None when legacy global reads remain enabled."""
    actor_id = actor_id if actor_id is not None else current_project_actor_id()
    transaction_scope = nullcontext() if connection.in_atomic_block else transaction.atomic()
    with transaction_scope:
        if not get_effective_config().access.project_isolation_enabled:
            return None
        if actor_id is None:
            return set()
        actor = _lock_access_state(actor_id)
        if actor.is_superuser:
            return None
        return _project_ids_for_permission(actor_id, permission)


def visible_assets(
    actor_id: int | None, *, queryset: QuerySet[Asset] | None = None,
) -> QuerySet[Asset]:
    assets = Asset.objects.all() if queryset is None else queryset
    project_ids = project_ids_for_actor(actor_id)
    if project_ids is None:
        return assets
    return assets.filter(project_id__in=project_ids)


def visible_scans(
    actor_id: int | None, *, queryset: QuerySet[ScanRun] | None = None,
) -> QuerySet[ScanRun]:
    scans = ScanRun.objects.all() if queryset is None else queryset
    project_ids = project_ids_for_actor(actor_id)
    if project_ids is None:
        return scans
    return scans.filter(asset__project_id__in=project_ids)


def visible_findings(
    actor_id: int | None, *, queryset: QuerySet[Finding] | None = None,
) -> QuerySet[Finding]:
    findings = Finding.objects.all() if queryset is None else queryset
    return findings.filter(asset_id__in=visible_assets(actor_id).values("pk"))


def require_asset_permission(
    actor_id: int, asset_id: int, permission: Literal["read", "operate"], *,
    lock_asset: bool = True,
) -> Asset:
    """Revalidate a grant; omit the asset lock only when the caller does not mutate it.

    The shared authorization lock serializes changes to grants and project assignments.
    """
    actor = _lock_access_state(actor_id)
    assets = Asset.objects.select_for_update() if lock_asset else Asset.objects
    asset = assets.filter(pk=asset_id).first()
    if asset is None:
        raise Asset.DoesNotExist
    if not get_effective_config().access.project_isolation_enabled or actor.is_superuser:
        return asset
    if asset.project_id is None:
        raise PermissionError("Unassigned assets are restricted to administrators.")
    if asset.project_id not in _project_ids_for_permission(actor_id, permission):
        raise PermissionError("Project access is not authorized.")
    return asset


def require_project_permission(
    actor_id: int, project_id: int | None, permission: ProjectPermission,
) -> None:
    actor = _lock_access_state(actor_id)
    if not get_effective_config().access.project_isolation_enabled or actor.is_superuser:
        return
    if project_id is None:
        raise PermissionError("Unassigned resources are restricted to administrators.")
    if project_id not in _project_ids_for_permission(actor_id, permission):
        raise PermissionError("Project access is not authorized.")


def scoped_assets_for_actor(
    actor_id: int, permission: ProjectPermission = "read",
) -> set[int] | None:
    """Resolve visible asset IDs; None preserves legacy global access."""
    project_ids = project_ids_for_actor(actor_id, permission)
    if project_ids is None:
        return None
    return set(Asset.objects.filter(project_id__in=project_ids).values_list("pk", flat=True))


def scope_assets_by_id(
    queryset: QuerySet[Asset], actor_id: int, permission: ProjectPermission = "read",
) -> QuerySet[Asset]:
    project_ids = project_ids_for_actor(actor_id, permission)
    if project_ids is None:
        return queryset
    return queryset.filter(project_id__in=project_ids)
