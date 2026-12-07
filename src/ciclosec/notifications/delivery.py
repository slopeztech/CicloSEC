"""Bounded, secret-safe email and HTTPS webhook delivery."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import smtplib
import socket
import ssl
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.mail import EmailMessage
from django.core.validators import validate_email
from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone

from ciclosec.assets.ip_targets import validate_address
from ciclosec.common.config import ConfigurationError, resolve_environment_value
from ciclosec.common.settings_service import get_effective_config
from ciclosec.notifications.models import (
    NotificationAttempt,
    NotificationConnectionTest,
    NotificationDelivery,
    NotificationEvent,
    NotificationRoute,
)

REQUEST_TIMEOUT_SECONDS = 8
MAX_ATTEMPTS = 5
MAX_DELIVERY_BATCH = 50
MAX_SUMMARY_ITEMS = 10
_EVENT_SEVERITY_RANK = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class NotificationDeliveryError(Exception):
    """A delivery failure with a non-sensitive code safe to persist."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str) -> None:
        self._pinned_address = address
        self._tls_hostname = hostname
        self._tls_context = ssl.create_default_context()
        super().__init__(
            hostname,
            port=443,
            timeout=REQUEST_TIMEOUT_SECONDS,
            context=self._tls_context,
        )

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._pinned_address, self.port),
            timeout=self.timeout,
        )
        try:
            self.sock = self._tls_context.wrap_socket(
                sock,
                server_hostname=self._tls_hostname,
            )
        except BaseException:
            sock.close()
            raise


def _webhook_target(route: NotificationRoute) -> tuple[str, str, str, bytes]:
    try:
        raw_url = _resolve_route_secret(
            route.webhook_url_secret_provider,
            route.webhook_url_secret_name,
            route.webhook_url_env,
        )
        parts = urlsplit(raw_url)
        hostname = parts.hostname
        if (
            len(raw_url) > 2048
            or any(ord(char) <= 32 or ord(char) == 127 for char in raw_url)
            or parts.scheme.casefold() != "https"
            or hostname is None
            or parts.port not in (None, 443)
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
        ):
            raise NotificationDeliveryError("webhook_url_invalid")
        hostname = hostname.encode("idna").decode("ascii").casefold()
        if hostname.endswith("."):
            hostname = hostname[:-1]
        if not hostname:
            raise NotificationDeliveryError("webhook_url_invalid")
        try:
            address_results = socket.getaddrinfo(
                hostname,
                443,
                type=socket.SOCK_STREAM,
            )
        except OSError:
            raise NotificationDeliveryError("webhook_dns_failed") from None
        if any(not isinstance(item[4][0], str) for item in address_results):
            raise NotificationDeliveryError("webhook_dns_failed")
        addresses = {str(item[4][0]) for item in address_results}
        if not addresses:
            raise NotificationDeliveryError("webhook_dns_failed")
        validated: list[str] = []
        for address in sorted(addresses):
            try:
                validated.append(validate_address(address))
            except ValueError:
                raise NotificationDeliveryError("webhook_address_blocked") from None
        secret = _resolve_route_secret(
            route.signing_secret_provider,
            route.signing_secret_name,
            route.signing_secret_env,
        ).encode("utf-8")
        if len(secret) < 32:
            raise NotificationDeliveryError("webhook_signing_secret_invalid")
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        if not path.startswith("/") or len(path) > 2048:
            raise NotificationDeliveryError("webhook_url_invalid")
        return hostname, validated[0], path, secret
    except ConfigurationError:
        raise NotificationDeliveryError("webhook_configuration_missing") from None
    except (UnicodeError, ValueError):
        raise NotificationDeliveryError("webhook_url_invalid") from None


def _resolve_route_secret(provider: str, name: str, environment_name: str) -> str:
    if provider:
        try:
            from ciclosec.workflows.secret_actions import (
                WorkflowSecretError,
                resolve_secret_value,
            )

            return resolve_secret_value(provider, name)
        except (WorkflowSecretError, PermissionDenied, ValidationError, ConfigurationError):
            raise NotificationDeliveryError("webhook_configuration_missing") from None
    return resolve_environment_value(environment_name)


def _payload(event: NotificationEvent) -> bytes:
    document = {
        "event_id": event.pk,
        "event_type": event.event_type,
        "project_id": event.project_id,
        "created_at": event.created_at.isoformat(),
        "severity": event.severity,
        "data": event.payload,
    }
    try:
        encoded = json.dumps(
            document,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise NotificationDeliveryError("payload_invalid") from None
    if len(encoded) > 16 * 1024:
        raise NotificationDeliveryError("payload_too_large")
    return encoded


def _send_webhook(route: NotificationRoute, event: NotificationEvent) -> None:
    hostname, address, path, secret = _webhook_target(route)
    body = _payload(event)
    signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
    connection_to_host = _PinnedHTTPSConnection(hostname, address)
    try:
        connection_to_host.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "X-CicloSec-Signature": f"sha256={signature}",
                "X-CicloSec-Event-Id": str(event.pk),
            },
        )
        response = connection_to_host.getresponse()
        if not 200 <= response.status < 300:
            raise NotificationDeliveryError("webhook_http_rejected")
    except NotificationDeliveryError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError):
        raise NotificationDeliveryError("webhook_request_failed") from None
    finally:
        connection_to_host.close()


def _send_email(route: NotificationRoute, event: NotificationEvent) -> None:
    sender = settings.DEFAULT_FROM_EMAIL
    if not sender or not settings.EMAIL_HOST or not settings.EMAIL_PORT or not route.email_address:
        raise NotificationDeliveryError("email_configuration_missing")
    if not (settings.EMAIL_USE_TLS or settings.EMAIL_USE_SSL):
        raise NotificationDeliveryError("email_tls_required")
    try:
        validate_email(sender)
    except ValidationError:
        raise NotificationDeliveryError("email_configuration_invalid") from None
    body = _payload(event).decode("utf-8")
    message = EmailMessage(
        subject=f"CicloSec notification: {event.event_type}",
        body=body,
        from_email=sender,
        to=[route.email_address],
    )
    try:
        sent = message.send(fail_silently=False)
    except (OSError, ssl.SSLError, smtplib.SMTPException, TimeoutError):
        raise NotificationDeliveryError("email_transport_failed") from None
    if sent != 1:
        raise NotificationDeliveryError("email_not_sent")


def send_notification(route: NotificationRoute, event: NotificationEvent) -> None:
    if route.channel == NotificationRoute.Channel.EMAIL:
        _send_email(route, event)
    elif route.channel == NotificationRoute.Channel.WEBHOOK:
        _send_webhook(route, event)
    else:
        raise NotificationDeliveryError("channel_unsupported")


def _retry_delay(attempt: int) -> timedelta:
    return timedelta(seconds=min(60 * (2 ** max(0, attempt - 1)), 3600))


def _claim_deliveries(limit: int) -> list[int]:
    now = timezone.now()
    skip_locked = connection.features.has_select_for_update_skip_locked
    with transaction.atomic():
        due = (
            NotificationDelivery.objects.select_for_update(skip_locked=skip_locked)
            .filter(
                Q(
                    status=NotificationDelivery.Status.PENDING,
                    next_attempt_at__lte=now,
                )
                | Q(
                    status=NotificationDelivery.Status.SENDING,
                    lease_until__lte=now,
                )
            )
            .order_by("next_attempt_at", "pk")[:limit]
        )
        ids: list[int] = []
        for delivery in due:
            if delivery.attempt_count >= MAX_ATTEMPTS:
                delivery.status = NotificationDelivery.Status.DEAD
                delivery.lease_until = None
                delivery.last_error_code = "worker_lost"
                delivery.save(update_fields=["status", "lease_until", "last_error_code"])
                NotificationAttempt.objects.create(
                    delivery=delivery,
                    number=delivery.attempt_count,
                    outcome=NotificationAttempt.Outcome.DEAD,
                    error_code="worker_lost",
                )
                continue
            delivery.status = NotificationDelivery.Status.SENDING
            delivery.attempt_count += 1
            delivery.lease_until = now + timedelta(seconds=60)
            delivery.save(update_fields=["status", "attempt_count", "lease_until"])
            ids.append(delivery.pk)
        return ids


def _deliver_one(delivery_id: int) -> None:
    delivery = NotificationDelivery.objects.select_related("event", "route").get(pk=delivery_id)
    try:
        send_notification(delivery.route, delivery.event)
    except NotificationDeliveryError as error:
        failed_at = timezone.now()
        exhausted = delivery.attempt_count >= MAX_ATTEMPTS
        with transaction.atomic():
            updated = NotificationDelivery.objects.filter(
                pk=delivery.pk,
                status=NotificationDelivery.Status.SENDING,
            ).update(
                status=(
                    NotificationDelivery.Status.DEAD
                    if exhausted
                    else NotificationDelivery.Status.PENDING
                ),
                next_attempt_at=failed_at + _retry_delay(delivery.attempt_count),
                lease_until=None,
                last_error_code=error.code,
            )
            if updated:
                NotificationAttempt.objects.create(
                    delivery=delivery,
                    number=delivery.attempt_count,
                    outcome=(
                        NotificationAttempt.Outcome.DEAD
                        if exhausted
                        else NotificationAttempt.Outcome.RETRYING
                    ),
                    error_code=error.code,
                )
    else:
        with transaction.atomic():
            updated = NotificationDelivery.objects.filter(
                pk=delivery.pk,
                status=NotificationDelivery.Status.SENDING,
            ).update(
                status=NotificationDelivery.Status.DELIVERED,
                lease_until=None,
                last_error_code="",
                delivered_at=timezone.now(),
            )
            if updated:
                NotificationAttempt.objects.create(
                    delivery=delivery,
                    number=delivery.attempt_count,
                    outcome=NotificationAttempt.Outcome.SUCCEEDED,
                )


@transaction.atomic
def _create_due_summaries() -> int:
    now = timezone.now()
    due_routes = (
        NotificationRoute.objects.select_for_update()
        .filter(
            enabled=True,
            summary_interval__in=[
                NotificationRoute.SummaryInterval.DAILY,
                NotificationRoute.SummaryInterval.WEEKLY,
            ],
            next_summary_at__lte=now,
        )
        .order_by("pk")
    )
    created = 0
    for route in due_routes:
        interval = (
            timedelta(days=1)
            if route.summary_interval == NotificationRoute.SummaryInterval.DAILY
            else timedelta(days=7)
        )
        start = route.last_summary_at or (now - interval)
        matching_events = NotificationEvent.objects.filter(
            event_type__in=route.event_types,
            created_at__gt=start,
            created_at__lte=now,
        )
        if route.project_id is None:
            matching_events = matching_events.filter(project__isnull=True)
        else:
            matching_events = matching_events.filter(project_id=route.project_id)
        if route.minimum_severity != NotificationRoute.Severity.ALL:
            allowed_severities = [
                severity
                for severity, rank in _EVENT_SEVERITY_RANK.items()
                if rank >= _EVENT_SEVERITY_RANK[route.minimum_severity]
            ]
            matching_events = matching_events.filter(severity__in=allowed_severities)
        event_count = matching_events.count()
        selected = list(matching_events.order_by("created_at", "pk")[:MAX_SUMMARY_ITEMS])
        if selected:
            summary_payload = {
                "window_start": start.isoformat(),
                "window_end": now.isoformat(),
                "event_count": event_count,
                "truncated": event_count > len(selected),
                "items": [
                    {
                        "event_id": event.pk,
                        "event_type": event.event_type,
                        "severity": event.severity,
                        "created_at": event.created_at.isoformat(),
                        "data": event.payload,
                    }
                    for event in selected
                ],
            }
            severity = max(
                (event.severity for event in selected),
                key=lambda value: _EVENT_SEVERITY_RANK[value],
            )
            summary = NotificationEvent.objects.create(
                event_type="summary",
                project_id=route.project_id,
                dedupe_key=hashlib.sha256(
                    f"summary:{route.pk}:{start.isoformat()}:{now.isoformat()}".encode()
                ).hexdigest(),
                severity=severity,
                payload=summary_payload,
            )
            NotificationDelivery.objects.get_or_create(event=summary, route=route)
            created += 1
        route.last_summary_at = now
        route.next_summary_at = now + interval
        route.save(update_fields=["last_summary_at", "next_summary_at", "updated_at"])
    return created


def process_due_deliveries(limit: int = MAX_DELIVERY_BATCH) -> int:
    """Create scheduled summaries and process one bounded batch from the outbox."""
    if type(limit) is not int or not 1 <= limit <= MAX_DELIVERY_BATCH:
        raise ValueError(f"Delivery batch size must be from 1 to {MAX_DELIVERY_BATCH}.")
    if not get_effective_config().notifications.enabled:
        return 0
    _create_due_summaries()
    ids = _claim_deliveries(limit)
    for delivery_id in ids:
        _deliver_one(delivery_id)
    return len(ids)


def test_route_connection(*, actor_id: int, route_id: int) -> NotificationConnectionTest:
    from ciclosec.notifications.services import _lock_administrator

    with transaction.atomic():
        _lock_administrator(actor_id)
        route = NotificationRoute.objects.select_for_update().get(pk=route_id)
    test_event = NotificationEvent(
        pk=0,
        event_type="connection_test",
        project_id=route.project_id,
        dedupe_key="",
        severity=NotificationEvent.Severity.INFORMATIONAL,
        payload={"message": "Explicit administrator connection test."},
    )
    try:
        send_notification(route, test_event)
    except NotificationDeliveryError as error:
        status = NotificationConnectionTest.Status.FAILED
        error_code = error.code
    else:
        status = NotificationConnectionTest.Status.SUCCEEDED
        error_code = ""
    with transaction.atomic():
        _lock_administrator(actor_id)
        result = NotificationConnectionTest.objects.create(
            route_id=route_id,
            requested_by_id=actor_id,
            status=status,
            error_code=error_code,
        )
    return result
