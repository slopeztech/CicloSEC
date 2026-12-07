"""MCP asset writes using the same serializers and source-update services as the API."""

from types import SimpleNamespace
from typing import Any, Literal

from django.contrib.admin.models import DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.db import transaction
from rest_framework.exceptions import ValidationError

from ciclosec.assets.access import (
    current_project_actor_id,
    project_isolation_enabled,
    require_project_permission,
    visible_assets,
)
from ciclosec.assets.api.serializers import (
    AssetSerializer,
    ContainerImageSerializer,
    IPTargetSerializer,
    RepositorySerializer,
    WebTargetSerializer,
)
from ciclosec.assets.models import Asset, ContainerImage, IPTarget, Repository, WebTarget
from ciclosec.assets.services import ASSET_MCP_DELETION_AUDIT_MESSAGE, record_asset_write
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission

Resource = Literal["asset", "repository", "container_image", "web_target", "ip_target"]
_RESOURCES: dict[Resource, tuple[Any, Any]] = {
    "asset": (Asset, AssetSerializer),
    "repository": (Repository, RepositorySerializer),
    "container_image": (ContainerImage, ContainerImageSerializer),
    "web_target": (WebTarget, WebTargetSerializer),
    "ip_target": (IPTarget, IPTargetSerializer),
}


class ResourceNotFound(Exception):
    """The selected asset or source no longer exists."""


def _require_project_access(asset_id: int, permission: Literal["read", "operate"]) -> Asset:
    if not project_isolation_enabled():
        asset = Asset.objects.filter(pk=asset_id).first()
        if asset is None:
            raise ResourceNotFound
        return asset
    actor_id = current_project_actor_id()
    if actor_id is None:
        raise PermissionDenied("MCP project access is not authorized.")
    asset = visible_assets(actor_id).filter(pk=asset_id).first()
    if asset is None:
        raise ResourceNotFound
    require_project_permission(actor_id, asset.project_id, permission)
    return asset


def get_source(*, resource: Resource, asset_id: int) -> dict[str, Any]:
    """Return a source's safe operational fields and its management identifier."""
    fields = {
        "repository": ("id", "asset", "provider", "owner", "repository_name", "ref"),
        "container_image": (
            "id", "asset", "image_reference", "resolved_digest", "digest_resolved_at",
        ),
        "web_target": (
            "id", "asset", "host", "scheme", "port", "path_scope", "source_revision",
            "verified", "verified_at", "verified_until", "verified_method",
        ),
        "ip_target": (
            "id", "asset", "address", "ports", "max_ports", "timeout_seconds",
            "interval_seconds", "port_delay_seconds", "source_revision", "authorized",
            "authorized_at", "authorized_until", "authorization_reference",
        ),
    }
    if resource == "asset":
        raise ValueError("Select an asset source, not an asset.")
    _require_project_access(asset_id, "read")
    model, serializer_class = _RESOURCES[resource]
    obj = model.objects.filter(asset_id=asset_id).first()
    if obj is None:
        raise ResourceNotFound
    data = serializer_class(obj).data
    return {"resource": resource, "data": {field: data[field] for field in fields[resource]}}


def manage_resource(
    *,
    actor: Any,
    resource: Resource,
    operation: Literal["create", "update", "delete"],
    values: dict[str, Any],
    resource_id: int | None,
    confirm: bool,
) -> dict[str, Any]:
    if confirm is not True:
        raise ValidationError({"confirm": "Explicit confirmation is required."})
    if (operation == "create") != (resource_id is None):
        raise ValidationError({"resource_id": "Provide an ID only for update or delete."})
    if operation == "delete" and values:
        raise ValidationError({"values": "Delete does not accept field values."})
    model, serializer_class = _RESOURCES[resource]
    with transaction.atomic():
        lock_mcp_permission("allow_asset_management")
        if not get_effective_config().mcp.enabled:
            raise PermissionDenied("MCP is disabled.")
        users = get_user_model().objects.select_for_update().filter(
            pk=actor.pk, is_active=True, is_staff=True
        )
        if operation == "delete":
            users = users.filter(is_superuser=True)
        if not users.exists():
            raise PermissionDenied("MCP asset management authorization was revoked.")
        try:
            queryset = model.objects.select_for_update() if resource == "asset" else model.objects
            obj = queryset.get(pk=resource_id) if resource_id else None
        except ObjectDoesNotExist:
            raise ResourceNotFound from None
        if obj is not None:
            asset_id = obj.pk if resource == "asset" else obj.asset_id
            if asset_id is None:
                raise ResourceNotFound
            _require_project_access(asset_id, "operate")
        if operation == "delete":
            if obj is None:
                raise ResourceNotFound
            LogEntry.objects.create(
                user_id=actor.pk,
                content_type=ContentType.objects.get_for_model(obj),
                object_id=str(obj.pk),
                object_repr=f"{obj._meta.label} #{obj.pk}",
                action_flag=DELETION,
                change_message=ASSET_MCP_DELETION_AUDIT_MESSAGE,
            )
            obj.delete()
            return {"id": resource_id, "deleted": True}
        serializer = serializer_class(
            instance=obj, data=values, partial=operation == "update",
            context={"request": SimpleNamespace(user=actor)},
        )
        writable = {name for name, field in serializer.fields.items() if not field.read_only}
        if set(values) - writable:
            raise ValidationError({"values": "Unsupported or read-only fields."})
        serializer.is_valid(raise_exception=True)
        asset = serializer.validated_data.get("asset")
        if isinstance(asset, Asset):
            if asset.pk is None:
                raise ResourceNotFound
            _require_project_access(asset.pk, "operate")
        elif resource == "asset" and operation == "create":
            if project_isolation_enabled():
                actor_id = current_project_actor_id()
                if actor_id is None:
                    raise PermissionDenied("MCP project access is not authorized.")
                require_project_permission(actor_id, None, "operate")
        obj = serializer.save()
        record_asset_write(actor_id=actor.pk, obj=obj, created=operation == "create", channel="MCP")
        result = dict(serializer.data)
        for field in ("credential_env", "challenge", "challenge_method", "challenge_expires_at"):
            result.pop(field, None)
        return result
