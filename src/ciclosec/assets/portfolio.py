"""Administrative portfolio mutations.

Project isolation is intentionally not exposed until all read and write
surfaces enforce it.
"""

from typing import Literal

from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection, transaction
from django.db.models import Model

from ciclosec.assets.models import Asset, Project, ProjectGroupGrant, ProjectTag, ProjectVersion
from ciclosec.common.models import ConfigurationState
from ciclosec.scans.models import ScanRun

Channel = Literal["API", "MCP", "UI"]
ProjectPermission = Literal["read", "operate", "export_sbom", "export_vex"]


def _lock_administrator(actor_id: int) -> None:
    ConfigurationState.objects.select_for_update().get(pk=1)
    if not get_user_model().objects.select_for_update().filter(
        pk=actor_id, is_active=True, is_superuser=True
    ).exists():
        raise PermissionDenied("An active superuser is required.")


def _audit(actor_id: int, obj: Model, action: int, channel: Channel) -> None:
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(obj),
        object_id=str(obj.pk),
        object_repr=f"{obj._meta.label} #{obj.pk}",
        action_flag=action,
        change_message=f"Portfolio change ({channel})",
    )


def _audit_grant(actor_id: int, grant: ProjectGroupGrant, action: int, channel: Channel) -> None:
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(grant),
        object_id=str(grant.pk),
        object_repr=f"Project #{grant.project_id}, group #{grant.group_id}",
        action_flag=action,
        change_message=(
            f"Portfolio grant ({channel}): read={grant.can_read}, "
            f"operate={grant.can_operate}, export_sbom={grant.can_export_sbom}, "
            f"export_vex={grant.can_export_vex}"
        ),
    )


@transaction.atomic
def save_project(
    *, actor_id: int, name: str, parent_id: int | None, archived: bool,
    project_id: int | None = None, channel: Channel = "API",
) -> Project:
    """Create or change a project, serializing hierarchy mutations."""
    _lock_administrator(actor_id)
    project = (
        Project.objects.select_for_update().get(pk=project_id)
        if project_id is not None else Project()
    )
    name = name.strip()
    if not name:
        raise ValidationError({"name": "A project name is required."})
    parent = Project.objects.get(pk=parent_id) if parent_id is not None else None
    if parent is not None and parent.archived:
        raise ValidationError({"parent": "An archived project cannot be a parent."})
    current = parent
    visited: set[int] = set()
    while current is not None:
        if current.pk == project.pk or current.pk in visited:
            raise ValidationError({"parent": "Project hierarchy cannot contain cycles."})
        visited.add(current.pk)
        current = current.parent
    created = project.pk is None
    project.name = name
    project.parent = parent
    project.archived = archived
    project.full_clean()
    project.save()
    _audit(actor_id, project, ADDITION if created else CHANGE, channel)
    return project


@transaction.atomic
def create_project_version(
    *, actor_id: int, project_id: int, name: str, channel: Channel = "API",
) -> ProjectVersion:
    _lock_administrator(actor_id)
    project = Project.objects.select_for_update().get(pk=project_id)
    if project.archived:
        raise ValidationError({"project": "An archived project cannot receive new versions."})
    version = ProjectVersion(project=project, name=name.strip())
    version.full_clean()
    version.save()
    _audit(actor_id, version, ADDITION, channel)
    return version


@transaction.atomic
def update_project_version(
    *, actor_id: int, project_id: int, version_id: int, name: str, archived: bool,
    channel: Channel = "API",
) -> ProjectVersion:
    _lock_administrator(actor_id)
    version = ProjectVersion.objects.select_related("project").get(
        pk=version_id, project_id=project_id
    )
    if version.project.archived and not archived:
        raise ValidationError({"archived": "A version of an archived project cannot be active."})
    version.name = name.strip()
    version.archived = archived
    version.full_clean()
    version.save(update_fields=["name", "archived"])
    _audit(actor_id, version, CHANGE, channel)
    return version


@transaction.atomic
def save_tag(
    *, actor_id: int, name: str, tag_id: int | None = None, channel: Channel = "API",
) -> ProjectTag:
    _lock_administrator(actor_id)
    tag = ProjectTag.objects.get(pk=tag_id) if tag_id is not None else ProjectTag()
    created = tag.pk is None
    tag.name = name.strip()
    tag.full_clean()
    tag.save()
    _audit(actor_id, tag, ADDITION if created else CHANGE, channel)
    return tag


@transaction.atomic
def delete_tag(*, actor_id: int, tag_id: int, channel: Channel = "API") -> None:
    _lock_administrator(actor_id)
    tag = ProjectTag.objects.get(pk=tag_id)
    if tag.projects.exists():
        raise ValidationError({"tag": "Remove the tag from all projects before deleting it."})
    _audit(actor_id, tag, DELETION, channel)
    tag.delete()


@transaction.atomic
def set_project_tag(
    *, actor_id: int, project_id: int, tag_id: int, present: bool, channel: Channel = "API",
) -> ProjectTag:
    _lock_administrator(actor_id)
    project = Project.objects.get(pk=project_id)
    tag = ProjectTag.objects.get(pk=tag_id)
    already_present = project.tags.filter(pk=tag.pk).exists()
    if present != already_present:
        if present:
            project.tags.add(tag)
        else:
            project.tags.remove(tag)
        LogEntry.objects.create(
            user_id=actor_id,
            content_type=ContentType.objects.get_for_model(project),
            object_id=str(project.pk),
            object_repr=f"Project #{project.pk}, tag #{tag.pk}",
            action_flag=CHANGE,
            change_message=f"Portfolio tag ({channel}): {'added' if present else 'removed'}",
        )
    return tag


@transaction.atomic
def set_group_grant(
    *, actor_id: int, project_id: int, group_id: int, can_read: bool,
    can_operate: bool, can_export_sbom: bool, can_export_vex: bool = False,
    channel: Channel = "API",
) -> ProjectGroupGrant:
    _lock_administrator(actor_id)
    project = Project.objects.get(pk=project_id)
    group = Group.objects.get(pk=group_id)
    grant, created = ProjectGroupGrant.objects.get_or_create(project=project, group=group)
    grant.can_read = can_read
    grant.can_operate = can_operate
    grant.can_export_sbom = can_export_sbom
    grant.can_export_vex = can_export_vex
    grant.save(update_fields=[
        "can_read", "can_operate", "can_export_sbom", "can_export_vex"
    ])
    _audit_grant(actor_id, grant, ADDITION if created else CHANGE, channel)
    return grant


@transaction.atomic
def remove_group_grant(
    *, actor_id: int, project_id: int, group_id: int, channel: Channel = "API",
) -> None:
    _lock_administrator(actor_id)
    grant = ProjectGroupGrant.objects.get(project_id=project_id, group_id=group_id)
    _audit_grant(actor_id, grant, DELETION, channel)
    grant.delete()


def effective_project_permissions(
    *, actor_id: int, project_id: int | None,
) -> frozenset[ProjectPermission]:
    """Compute grants while the caller's transaction holds the configuration lock."""
    if not connection.in_atomic_block:
        raise transaction.TransactionManagementError("An enclosing transaction is required.")
    ConfigurationState.objects.select_for_update().get(pk=1)
    actor = get_user_model().objects.select_for_update().get(pk=actor_id)
    if not actor.is_active:
        return frozenset()
    if actor.is_superuser:
        return frozenset(("read", "operate", "export_sbom", "export_vex"))
    if project_id is None:
        return frozenset()
    current: Project | None = Project.objects.get(pk=project_id)
    ancestors: set[int] = set()
    while current is not None:
        if current.pk in ancestors:
            raise ValidationError("Project hierarchy contains a cycle.")
        ancestors.add(current.pk)
        current = current.parent
    grants = ProjectGroupGrant.objects.filter(
        project_id__in=ancestors, group__user=actor
    ).values_list("can_read", "can_operate", "can_export_sbom", "can_export_vex")
    permissions: set[ProjectPermission] = set()
    for can_read, can_operate, can_export_sbom, can_export_vex in grants:
        if can_read:
            permissions.add("read")
        if can_operate:
            permissions.add("operate")
        if can_export_sbom:
            permissions.add("export_sbom")
        if can_export_vex:
            permissions.add("export_vex")
    return frozenset(permissions)


@transaction.atomic
def assign_asset_project(
    *, actor_id: int, asset_id: int, project_id: int, channel: Channel = "API",
) -> Asset:
    """Assign an asset without silently reclassifying existing scan versions."""
    _lock_administrator(actor_id)
    asset = Asset.objects.select_for_update().get(pk=asset_id)
    project = Project.objects.select_for_update().get(pk=project_id)
    if project.archived:
        raise ValidationError({"project": "The project is archived."})
    if asset.project_id is not None and asset.project_id != project.pk:
        if ScanRun.objects.filter(asset=asset).exists():
            raise ValidationError({"project": "An asset with scan history cannot be moved."})
    if asset.project_id != project.pk:
        asset.project = project
        asset.save(update_fields=["project", "updated_at"])
        _audit(actor_id, asset, CHANGE, channel)
    return asset


@transaction.atomic
def assign_scan_version(
    *, actor_id: int, scan_id: int, version_id: int, channel: Channel = "API",
) -> ScanRun:
    """Classify a historical scan only against its asset's project."""
    _lock_administrator(actor_id)
    asset_id = ScanRun.objects.values_list("asset_id", flat=True).get(pk=scan_id)
    asset = Asset.objects.select_for_update().get(pk=asset_id)
    scan = ScanRun.objects.select_for_update().get(pk=scan_id, asset=asset)
    version = ProjectVersion.objects.select_related("project").get(pk=version_id)
    if version.archived or version.project.archived:
        raise ValidationError({"version": "The project or version is archived."})
    if asset.project_id != version.project_id:
        raise ValidationError({"version": "The version must belong to the asset's project."})
    if scan.project_version_id not in (None, version.pk):
        raise ValidationError({"version": "A classified scan cannot be reassigned."})
    if scan.project_version_id is None:
        scan.project_version = version
        scan.save(update_fields=["project_version"])
        _audit(actor_id, scan, CHANGE, channel)
    return scan
