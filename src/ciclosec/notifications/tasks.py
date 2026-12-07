"""Scheduled processing for the durable notification outbox."""

from celery import shared_task

from ciclosec.notifications.delivery import process_due_deliveries
from ciclosec.notifications.monitoring import monitor_operational_alerts


@shared_task(
    name="ciclosec.notifications.tasks.process_notification_outbox_task",
    acks_late=True,
)  # type: ignore[untyped-decorator]
def process_notification_outbox_task() -> int:
    """Create due digests and process a bounded number of notification deliveries."""
    return process_due_deliveries()


@shared_task(
    name="ciclosec.notifications.tasks.monitor_operational_alerts_task",
    acks_late=True,
)  # type: ignore[untyped-decorator]
def monitor_operational_alerts_task() -> dict[str, int | bool]:
    """Periodically enqueue deduplicated source freshness and outbox alerts."""
    return monitor_operational_alerts()
