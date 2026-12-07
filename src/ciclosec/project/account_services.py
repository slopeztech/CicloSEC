"""Confirmed account and group administration shared by API and MCP."""

import json
from collections.abc import Mapping
from typing import Any, Literal

from django.conf import settings
from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Model
from django.forms import model_to_dict
from rest_framework.exceptions import ValidationError

from ciclosec.common.models import ConfigurationChange, ConfigurationState
from ciclosec.common.settings_service import EDITABLE_OPTIONS, effective_config
from ciclosec.intelligence.models import ManualSyncAuditEntry
from ciclosec.project.admin import (
    AccountChangeForm,
    AccountCreationForm,
    AccountPasswordForm,
    GroupChangeForm,
)
from ciclosec.scans.models import ReportAuditEntry

Channel = Literal["API", "MCP", "WORKFLOW"]


def _lock_admin(actor_id: int, channel: Channel) -> None:
    ConfigurationState.objects.select_for_update().get(pk=1)
    if channel == "MCP":
        config = effective_config(settings.CICLOSEC_CONFIG)
        if not config.mcp.enabled or not config.mcp.allow_account_management:
            raise PermissionDenied("MCP account administration is disabled.")
    actors = get_user_model().objects.select_for_update().filter(
        pk=actor_id, is_active=True, is_superuser=True
    )
    if channel == "MCP":
        actors = actors.filter(is_staff=True)
    if not actors.exists():
        raise PermissionDenied("An active authorized superuser is required.")


def _audit(actor_id: int, obj: Model, action: int, channel: Channel, fields: list[str]) -> None:
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(obj),
        object_id=str(obj.pk),
        object_repr=f"{obj._meta.label} #{obj.pk}",
        action_flag=action,
        change_message=json.dumps([{"changed": {"fields": fields}}, {"channel": channel}]),
    )


def _confirmed(data: Mapping[str, Any]) -> None:
    if data.get("confirm") is not True:
        raise ValidationError({"confirm": "Explicit confirmation is required."})


def _validate(form: Any) -> None:
    if not form.is_valid():
        raise ValidationError(form.errors.get_json_data())


def _account_data(user: Any) -> dict[str, Any]:
    return {
        "id": user.pk,
        "username": user.username,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "email": user.email,
        "is_staff": user.is_staff,
        "is_superuser": user.is_superuser,
        "is_active": user.is_active,
        "has_usable_password": user.has_usable_password(),
        "last_login": user.last_login,
        "date_joined": user.date_joined,
        "groups": list(user.groups.order_by("pk").values_list("pk", flat=True)),
        "user_permissions": list(user.user_permissions.order_by("pk").values_list("pk", flat=True)),
    }


def _group_data(group: Group) -> dict[str, Any]:
    return {
        "id": group.pk,
        "name": group.name,
        "permissions": list(group.permissions.order_by("pk").values_list("pk", flat=True)),
    }


def list_accounts(
    actor_id: int, channel: Channel, *, limit: int, offset: int
) -> dict[str, Any]:
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        users = get_user_model().objects.order_by("pk")
        return {
            "total": users.count(), "limit": limit, "offset": offset,
            "items": [_account_data(user) for user in users[offset:offset + limit]],
        }


def list_groups(actor_id: int, channel: Channel, *, limit: int, offset: int) -> dict[str, Any]:
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        groups = Group.objects.order_by("pk")
        return {
            "total": groups.count(), "limit": limit, "offset": offset,
            "items": [_group_data(group) for group in groups[offset:offset + limit]],
        }


def list_permissions(
    actor_id: int, channel: Channel, *, limit: int, offset: int
) -> dict[str, Any]:
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        permissions = Permission.objects.order_by("pk")
        items = permissions.values(
            "id", "name", "codename", "content_type__app_label", "content_type__model"
        )
        return {
            "total": permissions.count(), "limit": limit, "offset": offset,
            "items": [dict(item) for item in items[offset:offset + limit]],
        }


def get_account(actor_id: int, account_id: int, channel: Channel) -> dict[str, Any]:
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        return _account_data(get_user_model().objects.get(pk=account_id))


def get_group(actor_id: int, group_id: int, channel: Channel) -> dict[str, Any]:
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        return _group_data(Group.objects.get(pk=group_id))


def list_audit(
    actor_id: int, channel: Channel, *, kind: str, limit: int, offset: int
) -> dict[str, Any]:
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        if kind == "actions":
            entries = LogEntry.objects.select_related("content_type").order_by(
                "-action_time", "-id"
            )
            total = entries.count()
            items = [
                {
                    "id": entry.pk, "actor_id": entry.user_id, "created_at": entry.action_time,
                    "details": {
                        "action_flag": entry.action_flag,
                        "object_id": (
                            entry.object_id
                            if entry.object_id and entry.object_id.isdecimal()
                            and len(entry.object_id) <= 20 else None
                        ),
                        "app_label": entry.content_type.app_label if entry.content_type else None,
                        "model": entry.content_type.model if entry.content_type else None,
                    },
                }
                for entry in entries[offset:offset + limit]
            ]
        elif kind == "configuration":
            changes = ConfigurationChange.objects.filter(key__in=EDITABLE_OPTIONS).order_by(
                "-created_at", "-id"
            )
            total = changes.count()
            items = [
                {
                    "id": entry.pk, "actor_id": entry.actor_id, "created_at": entry.created_at,
                    "details": {
                        "revision": entry.revision, "key": entry.key,
                    },
                }
                for entry in changes[offset:offset + limit]
            ]
        elif kind == "reports":
            reports = ReportAuditEntry.objects.order_by("-created_at", "-id")
            total = reports.count()
            items = [
                {
                    "id": entry.pk, "actor_id": entry.actor_id, "created_at": entry.created_at,
                    "details": {
                        "asset_id": entry.asset_id_value, "scan_id": entry.scan_id_value,
                        "start": entry.start, "end": entry.end, "format": entry.format,
                        "affected_status": entry.affected_status,
                        "include_packages": entry.include_packages,
                        "include_evidence": entry.include_evidence,
                    },
                }
                for entry in reports[offset:offset + limit]
            ]
        elif kind == "intelligence":
            syncs = ManualSyncAuditEntry.objects.order_by("-created_at", "-id")
            total = syncs.count()
            items = [
                {
                    "id": entry.pk, "actor_id": entry.actor_id, "created_at": entry.created_at,
                    "details": {
                        "request_id": str(entry.request_id), "channel": entry.channel,
                        "provider": entry.provider, "outcome": entry.outcome,
                        "reservation_id": entry.reservation_id,
                    },
                }
                for entry in syncs[offset:offset + limit]
            ]
        else:
            raise ValueError("Invalid audit type.")
        return {"kind": kind, "total": total, "limit": limit, "offset": offset, "items": items}


def create_account(actor_id: int, data: Mapping[str, Any], channel: Channel) -> dict[str, Any]:
    _confirmed(data)
    fields = dict(data)
    fields["usable_password"] = str(fields.get("usable_password", True)).lower()
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        form = AccountCreationForm(data=fields)
        _validate(form)
        user = form.save()
        _audit(actor_id, user, ADDITION, channel, ["Account created"])
        return _account_data(user)


_ACCOUNT_FIELDS = (
    "username", "first_name", "last_name", "email", "is_staff", "is_superuser", "is_active",
    "last_login", "date_joined", "groups", "user_permissions",
)


def update_account(
    actor_id: int, account_id: int, data: Mapping[str, Any], channel: Channel
) -> dict[str, Any]:
    _confirmed(data)
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        user = get_user_model().objects.select_for_update().get(pk=account_id)
        fields = model_to_dict(user, fields=_ACCOUNT_FIELDS)
        fields["last_login"] = user.last_login
        fields["date_joined"] = user.date_joined
        fields["groups"] = list(user.groups.values_list("pk", flat=True))
        fields["user_permissions"] = list(user.user_permissions.values_list("pk", flat=True))
        fields.update(data)
        form = AccountChangeForm(data=fields, instance=user)
        _validate(form)
        user = form.save()
        _audit(actor_id, user, CHANGE, channel, sorted(set(data) - {"confirm"}))
        return _account_data(user)


def change_password(
    actor_id: int, account_id: int, data: Mapping[str, Any], channel: Channel
) -> dict[str, Any]:
    _confirmed(data)
    fields = dict(data)
    fields["usable_password"] = str(fields.get("usable_password", True)).lower()
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        user = get_user_model().objects.select_for_update().get(pk=account_id)
        form = AccountPasswordForm(user, data=fields)
        _validate(form)
        user = form.save()
        _audit(actor_id, user, CHANGE, channel, ["Password changed"])
        return _account_data(user)


def save_group(
    actor_id: int, data: Mapping[str, Any], channel: Channel, group_id: int | None = None
) -> dict[str, Any]:
    _confirmed(data)
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        group = Group.objects.select_for_update().get(pk=group_id) if group_id else Group()
        before = (
            list(group.permissions.order_by("pk").values_list("pk", flat=True)) if group_id else []
        )
        fields = {"name": group.name, "permissions": before, **data}
        form = GroupChangeForm(data=fields, instance=group)
        _validate(form)
        group = form.save()
        after = list(group.permissions.order_by("pk").values_list("pk", flat=True))
        _audit(
            actor_id, group, CHANGE if group_id else ADDITION, channel,
            [f"Permission IDs: {before} -> {after}"],
        )
        return _group_data(group)


def delete_group(actor_id: int, group_id: int, data: Mapping[str, Any], channel: Channel) -> None:
    _confirmed(data)
    with transaction.atomic():
        _lock_admin(actor_id, channel)
        group = Group.objects.select_for_update().get(pk=group_id)
        permissions = list(group.permissions.order_by("pk").values_list("pk", flat=True))
        members = group.user_set.count()
        _audit(actor_id, group, DELETION, channel, [
            f"Permission IDs: {permissions}", f"Member count: {members}",
        ])
        group.delete()
