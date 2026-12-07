"""Low-cardinality operational metrics and scheduled alert generation."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from django.db.models import Count, Q
from django.utils import timezone

from ciclosec.common.config import duration_seconds
from ciclosec.common.settings_service import get_effective_config
from ciclosec.intelligence.services import get_source_freshness
from ciclosec.notifications.models import NotificationDelivery, NotificationEvent, NotificationRoute
from ciclosec.notifications.services import record_event
from ciclosec.scans.services import get_scan_queue_status

OUTBOX_BACKLOG_ALERT_THRESHOLD = 8_000


def collect_operational_metrics(*, now: datetime | None = None) -> dict[str, Any]:
    """Return bounded aggregate metrics without project, provider, or route labels."""
    current_time = now or timezone.now()
    queue = get_scan_queue_status()
    deliveries = NotificationDelivery.objects.aggregate(
        pending=Count("pk", filter=Q(status=NotificationDelivery.Status.PENDING)),
        sending=Count("pk", filter=Q(status=NotificationDelivery.Status.SENDING)),
        dead=Count("pk", filter=Q(status=NotificationDelivery.Status.DEAD)),
    )
    oldest_active = (
        NotificationDelivery.objects.filter(
            status__in=[NotificationDelivery.Status.PENDING, NotificationDelivery.Status.SENDING]
        )
        .order_by("created_at", "pk")
        .values_list("created_at", flat=True)
        .first()
    )
    source_counts = dict.fromkeys(("current", "stale", "unavailable", "unknown"), 0)
    config = get_effective_config()
    for provider, provider_config in config.intelligence.providers.items():
        if not provider_config.enabled:
            continue
        status = get_source_freshness(provider, now=current_time).status
        source_counts[status if status in source_counts else "unknown"] += 1

    return {
        "generated_at": current_time,
        "scan_queue": {
            "queued": queue["queued_count"],
            "queued_limit": queue["queued_limit"],
            "running": queue["running_count"],
            "running_limit": queue["running_limit"],
            "delivery_uncertain": queue["delivery_uncertain_count"],
        },
        "notification_outbox": {
            "pending": deliveries["pending"],
            "sending": deliveries["sending"],
            "dead": deliveries["dead"],
            "oldest_active_age_seconds": (
                max(0, int((current_time - oldest_active).total_seconds()))
                if oldest_active is not None
                else None
            ),
        },
        "intelligence_sources": source_counts,
        "enabled_notification_routes": NotificationRoute.objects.filter(enabled=True).count(),
    }


def monitor_operational_alerts(*, now: datetime | None = None) -> dict[str, int | bool]:
    """Record deduplicated alerts for stale sources and a saturated notification outbox."""
    current_time = now or timezone.now()
    config = get_effective_config()
    if not config.notifications.enabled:
        return {"stale_sources": 0, "outbox_alerted": False}

    stale_after_seconds = duration_seconds(config.intelligence.stale_after)
    stale_sources = 0
    for provider, provider_config in sorted(config.intelligence.providers.items()):
        if not provider_config.enabled:
            continue
        freshness = get_source_freshness(provider, now=current_time)
        if freshness.status != "stale" or freshness.last_success_at is None:
            continue
        stale_sources += 1
        last_success = freshness.last_success_at.isoformat()
        record_event(
            event_type=NotificationRoute.EventType.SOURCE_STALE,
            dedupe_key=f"source-stale:{provider}:{last_success}",
            project_id=None,
            severity=NotificationEvent.Severity.HIGH,
            payload={
                "provider": provider,
                "last_success_at": last_success,
                "stale_after_seconds": stale_after_seconds,
            },
        )

    outbox_counts = NotificationDelivery.objects.aggregate(
        pending=Count(
            "pk",
            filter=Q(
                status__in=[
                    NotificationDelivery.Status.PENDING,
                    NotificationDelivery.Status.SENDING,
                ]
            ),
        ),
        dead=Count("pk", filter=Q(status=NotificationDelivery.Status.DEAD)),
    )
    pending_count = outbox_counts["pending"]
    dead_count = outbox_counts["dead"]
    outbox_alerted = pending_count >= OUTBOX_BACKLOG_ALERT_THRESHOLD or dead_count > 0
    if outbox_alerted:
        interval_start = current_time.replace(minute=0, second=0, microsecond=0)
        record_event(
            event_type=NotificationRoute.EventType.OUTBOX_BACKLOG,
            dedupe_key=f"outbox-backlog:{interval_start.isoformat()}",
            project_id=None,
            severity=NotificationEvent.Severity.HIGH,
            payload={
                "pending_count": pending_count,
                "dead_count": dead_count,
                "threshold": OUTBOX_BACKLOG_ALERT_THRESHOLD,
            },
        )
    return {"stale_sources": stale_sources, "outbox_alerted": outbox_alerted}
