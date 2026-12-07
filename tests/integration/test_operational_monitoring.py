from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset
from ciclosec.common.config import (
    CicloSecConfig,
    IntelligenceConfig,
    IntelligenceProviderConfig,
    NotificationsConfig,
)
from ciclosec.intelligence.models import IntelligenceSource
from ciclosec.intelligence.services import SourceFreshness
from ciclosec.notifications import monitoring
from ciclosec.notifications.models import (
    NotificationDelivery,
    NotificationEvent,
    NotificationRoute,
)
from ciclosec.notifications.services import save_route
from ciclosec.project.celery import build_beat_schedule
from ciclosec.scans.models import ScanRun


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_operational_metrics_are_aggregated_and_superuser_only() -> None:
    admin = get_user_model().objects.create_superuser(username="ops-admin")
    user = get_user_model().objects.create_user(username="ops-reader")
    asset = Asset.objects.create(name="ops-asset", kind=Asset.Kind.REPOSITORY)
    ScanRun.objects.create(
        asset=asset,
        scanner_name="ops-fixture",
        status=ScanRun.Status.QUEUED,
    )
    route = NotificationRoute.objects.create(
        name="Ops route",
        project=None,
        channel=NotificationRoute.Channel.EMAIL,
        email_address="ops@example.com",
        event_types=[NotificationRoute.EventType.PROVIDER_FAILURE],
        enabled=True,
        created_by=admin,
        updated_by=admin,
    )
    event = NotificationEvent.objects.create(
        event_type=NotificationRoute.EventType.PROVIDER_FAILURE,
        project=None,
        dedupe_key="ops-metrics-fixture",
        payload={"provider": "nvd", "sync_run_id": 1, "secret": "must-not-appear"},
    )
    NotificationDelivery.objects.create(
        event=event,
        route=route,
        status=NotificationDelivery.Status.PENDING,
    )

    anonymous_response = APIClient().get("/api/admin/operations/metrics/")
    assert anonymous_response.status_code in {401, 403}
    user_client = APIClient()
    user_client.force_authenticate(user)
    assert user_client.get("/api/admin/operations/metrics/").status_code == 403

    admin_client = APIClient()
    admin_client.force_authenticate(admin)
    response = admin_client.get("/api/admin/operations/metrics/")
    assert response.status_code == 200
    assert response.data["scan_queue"]["queued"] == 1
    assert response.data["notification_outbox"]["pending"] == 1
    assert response.data["enabled_notification_routes"] == 1
    assert "secret" not in str(response.data)
    assert "ops-metrics-fixture" not in str(response.data)


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_stale_source_and_outbox_alerts_are_scheduled_and_deduplicated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_superuser(username="ops-alert-admin")
    now = timezone.now()
    last_success = now - timedelta(days=2)
    config = CicloSecConfig(
        intelligence=IntelligenceConfig(
            stale_after="24h",
            providers={"nvd": IntelligenceProviderConfig(enabled=True)},
        ),
        notifications=NotificationsConfig(enabled=True),
    )
    schedule = build_beat_schedule(config)
    assert schedule["monitor-operational-alerts"] == {
        "task": "ciclosec.notifications.tasks.monitor_operational_alerts_task",
        "schedule": timedelta(minutes=5),
    }
    source = SourceFreshness(
        provider="nvd",
        status=IntelligenceSource.Status.STALE,
        last_attempt_at=last_success,
        last_success_at=last_success,
        source_updated_at=last_success,
        last_error="redacted diagnostic",
    )
    monkeypatch.setattr(monitoring, "get_effective_config", lambda: config)
    monkeypatch.setattr(monitoring, "get_source_freshness", lambda _provider, now=None: source)
    monkeypatch.setattr(monitoring, "OUTBOX_BACKLOG_ALERT_THRESHOLD", 1)

    from ciclosec.notifications import services as notification_services

    monkeypatch.setattr(notification_services, "get_effective_config", lambda: config)
    save_route(
        actor_id=admin.pk,
        values={
            "project_id": None,
            "name": "Operations alerts",
            "channel": NotificationRoute.Channel.EMAIL,
            "email_address": "ops@example.com",
            "webhook_url_env": "",
            "signing_secret_env": "",
            "event_types": [
                NotificationRoute.EventType.SOURCE_STALE,
                NotificationRoute.EventType.OUTBOX_BACKLOG,
            ],
            "enabled": True,
        },
    )

    first = monitoring.monitor_operational_alerts(now=now)
    second = monitoring.monitor_operational_alerts(now=now)

    assert first == {"stale_sources": 1, "outbox_alerted": True}
    assert second == first
    assert NotificationEvent.objects.filter(
        event_type=NotificationRoute.EventType.SOURCE_STALE
    ).count() == 1
    assert NotificationEvent.objects.filter(
        event_type=NotificationRoute.EventType.OUTBOX_BACKLOG
    ).count() == 1
    assert NotificationDelivery.objects.count() == 2
    stale_payload = NotificationEvent.objects.get(
        event_type=NotificationRoute.EventType.SOURCE_STALE
    ).payload
    assert stale_payload["provider"] == "nvd"
    assert "last_error" not in stale_payload
    assert "redacted diagnostic" not in str(stale_payload)
