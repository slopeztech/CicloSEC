"""Authenticated access to report history without stored report content."""

from typing import Any, Literal

from django.contrib.admin.models import DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.db import transaction

from ciclosec.assets.access import project_ids_for_actor, visible_assets
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission
from ciclosec.scans.models import ReportHistoryEntry

Channel = Literal["API", "MCP"]


def _lock_actor(actor_id: int, channel: Channel) -> Any:
    if channel == "MCP":
        lock_mcp_permission("allow_report_generation")
        if not get_effective_config().mcp.enabled:
            raise PermissionDenied("MCP is disabled.")
    users = get_user_model().objects.select_for_update().filter(pk=actor_id, is_active=True)
    if channel == "MCP":
        users = users.filter(is_staff=True)
    actor = users.first()
    if actor is None:
        raise PermissionDenied("Report history authorization was revoked.")
    return actor


def list_history(actor_id: int, channel: Channel, *, limit: int, offset: int) -> dict[str, Any]:
    with transaction.atomic():
        project_ids_for_actor(actor_id)
        actor = _lock_actor(actor_id, channel)
        history = ReportHistoryEntry.objects.all()
        if not actor.is_superuser:
            history = history.filter(actor_id=actor.pk)
        history = history.filter(asset_id_value__in=visible_assets(actor.pk).values("pk"))
        fields = (
            "id",
            "actor_id",
            "asset_id_value",
            "scan_id_value",
            "start",
            "end",
            "affected_status",
            "format",
            "include_packages",
            "include_evidence",
            "include_licenses",
            "include_project_metrics",
            "channel",
            "created_at",
        )
        return {
            "total": history.count(),
            "limit": limit,
            "offset": offset,
            "items": [dict(row) for row in history.values(*fields)[offset : offset + limit]],
        }


def delete_history(actor_id: int, entry_id: int, channel: Channel, *, confirm: bool) -> None:
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    with transaction.atomic():
        project_ids_for_actor(actor_id)
        actor = _lock_actor(actor_id, channel)
        history = ReportHistoryEntry.objects.select_for_update()
        if not actor.is_superuser:
            history = history.filter(actor_id=actor.pk)
        history = history.filter(asset_id_value__in=visible_assets(actor.pk).values("pk"))
        entry = history.get(pk=entry_id)
        LogEntry.objects.create(
            user_id=actor_id,
            content_type=ContentType.objects.get_for_model(entry),
            object_id=str(entry.pk),
            object_repr=f"scans.ReportHistoryEntry #{entry.pk}",
            action_flag=DELETION,
            change_message=f"Confirmed report history deletion via {channel}",
        )
        entry.delete()
