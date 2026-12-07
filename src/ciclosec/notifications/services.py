"""Administrative notification routing and transactional outbox creation."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from typing import Any

from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.utils import timezone

from ciclosec.assets.models import Project
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import get_effective_config
from ciclosec.notifications.models import (
    NotificationDelivery,
    NotificationEvent,
    NotificationRoute,
)

_ENVIRONMENT_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
MAX_PENDING_DELIVERIES = 10_000
_MAX_PAYLOAD_BYTES = 16 * 1024
_SEVERITY_RANK = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_SEVERITY_ALIASES = {
    "critical": NotificationEvent.Severity.CRITICAL,
    "high": NotificationEvent.Severity.HIGH,
    "medium": NotificationEvent.Severity.MEDIUM,
    "moderate": NotificationEvent.Severity.MEDIUM,
    "low": NotificationEvent.Severity.LOW,
    "informational": NotificationEvent.Severity.INFORMATIONAL,
    "info": NotificationEvent.Severity.INFORMATIONAL,
    "negligible": NotificationEvent.Severity.INFORMATIONAL,
}
_EVENT_PAYLOAD_FIELDS = {
    NotificationRoute.EventType.IMPORT_SUCCEEDED.value: {
        "import_id",
        "asset_id",
        "project_version_id",
        "format",
    },
    NotificationRoute.EventType.NEW_VULNERABILITY.value: {
        "finding_id",
        "asset_id",
        "scan_run_id",
        "vulnerability_id",
    },
    NotificationRoute.EventType.POLICY_VIOLATION.value: {
        "evaluation_id",
        "asset_id",
        "scan_run_id",
        "outcome",
    },
    NotificationRoute.EventType.PROVIDER_FAILURE.value: {"provider", "sync_run_id"},
    NotificationRoute.EventType.SOURCE_STALE.value: {
        "provider",
        "last_success_at",
        "stale_after_seconds",
    },
    NotificationRoute.EventType.OUTBOX_BACKLOG.value: {
        "pending_count",
        "dead_count",
        "threshold",
    },
}
_GLOBAL_EVENT_TYPES = {
    NotificationRoute.EventType.PROVIDER_FAILURE.value,
    NotificationRoute.EventType.SOURCE_STALE.value,
    NotificationRoute.EventType.OUTBOX_BACKLOG.value,
}


def _lock_administrator(actor_id: int) -> None:
    if not transaction.get_connection().in_atomic_block:
        raise transaction.TransactionManagementError(
            "Notification administration requires a transaction."
        )
    ConfigurationState.objects.select_for_update().get(pk=1)
    actor = (
        get_user_model()
        .objects.select_for_update()
        .filter(
            pk=actor_id,
            is_active=True,
            is_staff=True,
            is_superuser=True,
        )
        .first()
    )
    if actor is None:
        raise PermissionDenied("An active superuser is required.")


def _audit_route(actor_id: int, route: NotificationRoute, action: int) -> None:
    action_name = {
        ADDITION: "created",
        CHANGE: "updated",
        DELETION: "disabled",
    }[action]
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(route),
        object_id=str(route.pk),
        object_repr=f"Notification route #{route.pk}: {route.name}",
        action_flag=action,
        change_message=f"Notification route {action_name} (admin API)",
    )


def _validate_route_values(values: dict[str, Any]) -> dict[str, Any]:
    name = values.get("name")
    channel = values.get("channel")
    project_id = values.get("project_id")
    event_types = values.get("event_types")
    minimum_severity = values.get("minimum_severity", NotificationRoute.Severity.ALL)
    summary_interval = values.get("summary_interval", NotificationRoute.SummaryInterval.NONE)
    enabled = values.get("enabled", False)
    if (
        not isinstance(name, str)
        or not name.strip()
        or len(name.strip()) > 128
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise ValidationError({"name": "A route name of 1 to 128 characters is required."})
    if channel not in NotificationRoute.Channel.values:
        raise ValidationError({"channel": "Select email or webhook."})
    if project_id is not None and (
        type(project_id) is not int or not Project.objects.filter(pk=project_id).exists()
    ):
        raise ValidationError({"project_id": "Project does not exist."})
    if (
        not isinstance(event_types, list)
        or not event_types
        or len(event_types) > len(NotificationRoute.EventType.choices)
        or any(value not in NotificationRoute.EventType.values for value in event_types)
        or len(set(event_types)) != len(event_types)
    ):
        raise ValidationError({"event_types": "Select distinct supported event types."})
    if minimum_severity not in NotificationRoute.Severity.values:
        raise ValidationError({"minimum_severity": "Select a supported minimum severity."})
    if summary_interval not in NotificationRoute.SummaryInterval.values:
        raise ValidationError({"summary_interval": "Select a supported summary interval."})
    if type(enabled) is not bool:
        raise ValidationError({"enabled": "Enabled must be a boolean."})
    if project_id is None and not set(event_types).issubset(_GLOBAL_EVENT_TYPES):
        raise ValidationError({"project_id": "Global routes may receive operational events only."})
    if project_id is not None and set(event_types).intersection(_GLOBAL_EVENT_TYPES):
        raise ValidationError(
            {"event_types": "Operational events require a global administrative route."}
        )

    email_value = values.get("email_address", "")
    webhook_value = values.get("webhook_url_env", "")
    secret_value = values.get("signing_secret_env", "")
    webhook_provider_value = values.get("webhook_url_secret_provider", "")
    webhook_name_value = values.get("webhook_url_secret_name", "")
    signing_provider_value = values.get("signing_secret_provider", "")
    signing_name_value = values.get("signing_secret_name", "")
    if not all(
        isinstance(value, str)
        for value in (
            email_value,
            webhook_value,
            secret_value,
            webhook_provider_value,
            webhook_name_value,
            signing_provider_value,
            signing_name_value,
        )
    ):
        raise ValidationError({"destination": "Notification destination values must be strings."})
    email_address = email_value.strip()
    webhook_url_env = webhook_value.strip()
    signing_secret_env = secret_value.strip()
    webhook_url_secret_provider = webhook_provider_value.strip()
    webhook_url_secret_name = webhook_name_value.strip()
    signing_secret_provider = signing_provider_value.strip()
    signing_secret_name = signing_name_value.strip()
    if channel == NotificationRoute.Channel.EMAIL:
        if (
            webhook_url_env
            or webhook_url_secret_provider
            or webhook_url_secret_name
            or signing_secret_env
            or signing_secret_provider
            or signing_secret_name
        ):
            raise ValidationError({"channel": "Email routes cannot include webhook settings."})
        try:
            validate_email(email_address)
        except ValidationError:
            raise ValidationError({"email_address": "Enter a valid email address."}) from None
    else:
        if email_address:
            raise ValidationError({"email_address": "Webhook routes cannot include email."})
        references = (
            (webhook_url_env, webhook_url_secret_provider, webhook_url_secret_name),
            (signing_secret_env, signing_secret_provider, signing_secret_name),
        )
        for environment_name, provider, reference_name in references:
            if bool(environment_name) == bool(provider or reference_name):
                raise ValidationError(
                    {"webhook_url_env": "Choose either an environment name or a secret reference."}
                )
            if environment_name and not _ENVIRONMENT_NAME.fullmatch(environment_name):
                raise ValidationError(
                    {"webhook_url_env": "Webhook environment names must be uppercase identifiers."}
                )
            if provider or reference_name:
                try:
                    from ciclosec.workflows.secret_actions import validate_secret_reference

                    validate_secret_reference(provider, reference_name)
                except (PermissionDenied, ValidationError):
                    raise ValidationError(
                        {"webhook_url_secret_provider": "The webhook secret source is unavailable."}
                    ) from None

    return {
        "name": name.strip(),
        "project_id": project_id,
        "channel": channel,
        "email_address": email_address,
        "webhook_url_env": webhook_url_env,
        "webhook_url_secret_provider": webhook_url_secret_provider,
        "webhook_url_secret_name": webhook_url_secret_name,
        "signing_secret_env": signing_secret_env,
        "signing_secret_provider": signing_secret_provider,
        "signing_secret_name": signing_secret_name,
        "event_types": event_types,
        "minimum_severity": minimum_severity,
        "summary_interval": summary_interval,
        "enabled": enabled,
    }


def _summary_next_at(interval: str, now: datetime) -> datetime | None:
    if interval == NotificationRoute.SummaryInterval.DAILY:
        return now + timedelta(days=1)
    if interval == NotificationRoute.SummaryInterval.WEEKLY:
        return now + timedelta(days=7)
    return None


@transaction.atomic
def save_route(
    *, actor_id: int, values: dict[str, Any], route_id: int | None = None
) -> NotificationRoute:
    _lock_administrator(actor_id)
    cleaned = _validate_route_values(values)
    route = (
        NotificationRoute.objects.select_for_update().get(pk=route_id)
        if route_id is not None
        else NotificationRoute(created_by_id=actor_id)
    )
    if route_id is not None and route.project_id != cleaned["project_id"]:
        raise ValidationError({"project_id": "A route cannot be moved to another project."})
    prior_interval = route.summary_interval
    for field, value in cleaned.items():
        setattr(route, field, value)
    route.updated_by_id = actor_id
    now = timezone.now()
    if route.summary_interval != prior_interval or route.next_summary_at is None:
        route.last_summary_at = now
        route.next_summary_at = _summary_next_at(route.summary_interval, now)
    route.full_clean()
    try:
        with transaction.atomic():
            route.save()
    except IntegrityError:
        raise ValidationError(
            {"name": "A route with this name already exists for the project."}
        ) from None
    _audit_route(actor_id, route, ADDITION if route_id is None else CHANGE)
    return route


@transaction.atomic
def disable_route(*, actor_id: int, route_id: int) -> NotificationRoute:
    _lock_administrator(actor_id)
    route = NotificationRoute.objects.select_for_update().get(pk=route_id)
    if route.enabled:
        route.enabled = False
        route.updated_by_id = actor_id
        route.save(update_fields=["enabled", "updated_by", "updated_at"])
        _audit_route(actor_id, route, DELETION)
    return route


def _normalized_dedupe_key(value: str) -> str:
    if not value:
        raise ValidationError("Notification events require a deduplication key.")
    if len(value) <= 192:
        return value
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def notification_severity(value: str) -> str:
    return _SEVERITY_ALIASES.get(value.casefold(), NotificationEvent.Severity.INFORMATIONAL)


def _clean_payload(event_type: str, payload: dict[str, object]) -> dict[str, object]:
    allowed = _EVENT_PAYLOAD_FIELDS[event_type]
    if set(payload) - allowed:
        raise ValidationError("Notification payload contains unsupported fields.")
    result: dict[str, object] = {}
    for key, value in payload.items():
        if type(value) is int and value >= 0:
            result[key] = value
        elif isinstance(value, str) and len(value) <= 255 and "\x00" not in value:
            result[key] = value
        else:
            raise ValidationError("Notification payload contains an invalid value.")
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _MAX_PAYLOAD_BYTES:
        raise ValidationError("Notification payload exceeds its size limit.")
    return result


def _route_matches(
    route: NotificationRoute,
    *,
    project_id: int | None,
    event_type: str,
    severity: str,
) -> bool:
    if event_type not in route.event_types:
        return False
    if route.project_id != project_id:
        return False
    if route.minimum_severity == NotificationRoute.Severity.ALL:
        return True
    return _SEVERITY_RANK[severity] >= _SEVERITY_RANK[route.minimum_severity]


@transaction.atomic
def record_event(
    *,
    event_type: str,
    dedupe_key: str,
    payload: dict[str, object],
    project_id: int | None,
    severity: str = NotificationEvent.Severity.INFORMATIONAL,
) -> NotificationEvent | None:
    """Persist an event and its matching immediate deliveries in the caller's transaction."""
    config = get_effective_config().notifications
    if not config.enabled:
        return None
    if event_type not in _EVENT_PAYLOAD_FIELDS:
        raise ValidationError({"event_type": "Unsupported notification event type."})
    if severity not in NotificationEvent.Severity.values:
        raise ValidationError({"severity": "Unsupported notification severity."})
    if project_id is not None and not Project.objects.filter(pk=project_id).exists():
        raise ValidationError({"project_id": "Notification project does not exist."})
    clean_payload = _clean_payload(event_type, payload)
    event, created = NotificationEvent.objects.get_or_create(
        dedupe_key=_normalized_dedupe_key(dedupe_key),
        defaults={
            "event_type": event_type,
            "project_id": project_id,
            "severity": severity,
            "payload": clean_payload,
        },
    )
    if not created:
        return event
    routes = NotificationRoute.objects.filter(enabled=True).order_by("pk")
    pending_count = NotificationDelivery.objects.filter(
        status__in=[NotificationDelivery.Status.PENDING, NotificationDelivery.Status.SENDING]
    ).count()
    for route in routes:
        if (
            not _route_matches(
                route,
                project_id=project_id,
                event_type=event_type,
                severity=severity,
            )
            or route.summary_interval != NotificationRoute.SummaryInterval.NONE
        ):
            continue
        NotificationDelivery.objects.create(
            event=event,
            route=route,
            status=(
                NotificationDelivery.Status.DEAD
                if pending_count >= MAX_PENDING_DELIVERIES
                else NotificationDelivery.Status.PENDING
            ),
            last_error_code="queue_capacity" if pending_count >= MAX_PENDING_DELIVERIES else "",
        )
        pending_count += 1
    return event
