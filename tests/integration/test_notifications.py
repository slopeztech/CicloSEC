"""Administrative routing and durable outbox behavior."""

from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail
from django.db import transaction
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import save_project
from ciclosec.findings.models import Finding
from ciclosec.notifications import delivery
from ciclosec.notifications.delivery import NotificationDeliveryError
from ciclosec.notifications.models import (
    NotificationAttempt,
    NotificationConnectionTest,
    NotificationDelivery,
    NotificationEvent,
    NotificationRoute,
)
from ciclosec.notifications.services import record_event, save_route
from ciclosec.scanners.adapters import NormalizedFinding
from ciclosec.scanners.services import persist_findings
from ciclosec.scans.models import ScanRun

pytestmark = pytest.mark.usefixtures("configuration_state")


@pytest.fixture
def notification_context():
    admin = get_user_model().objects.create_superuser(username="notification-admin")
    project = save_project(
        actor_id=admin.pk,
        name="Notification project",
        parent_id=None,
        archived=False,
    )
    return admin, project


def _email_route(admin, project, **overrides):
    values = {
        "project_id": project.pk,
        "name": "Security email",
        "channel": NotificationRoute.Channel.EMAIL,
        "email_address": "security@example.com",
        "webhook_url_env": "",
        "signing_secret_env": "",
        "event_types": [NotificationRoute.EventType.NEW_VULNERABILITY],
        "minimum_severity": NotificationRoute.Severity.ALL,
        "summary_interval": NotificationRoute.SummaryInterval.NONE,
        "enabled": True,
    }
    values.update(overrides)
    return save_route(actor_id=admin.pk, values=values)


@pytest.mark.django_db
def test_outbox_is_transactional_and_deduplicates_event_delivery(notification_context):
    admin, project = notification_context
    route = _email_route(admin, project)
    payload = {
        "finding_id": 1,
        "asset_id": 2,
        "scan_run_id": 3,
        "vulnerability_id": "CVE-2026-1234",
    }

    event = record_event(
        event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
        dedupe_key="finding:1",
        project_id=project.pk,
        severity=NotificationEvent.Severity.HIGH,
        payload=payload,
    )
    duplicate = record_event(
        event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
        dedupe_key="finding:1",
        project_id=project.pk,
        severity=NotificationEvent.Severity.HIGH,
        payload=payload,
    )
    assert event is not None
    assert duplicate is not None
    assert duplicate.pk == event.pk
    assert NotificationDelivery.objects.filter(event=event, route=route).count() == 1

    with pytest.raises(RuntimeError, match="rollback"):
        with transaction.atomic():
            record_event(
                event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
                dedupe_key="finding:rollback",
                project_id=project.pk,
                severity=NotificationEvent.Severity.HIGH,
                payload={**payload, "finding_id": 4},
            )
            raise RuntimeError("rollback")
    assert not NotificationEvent.objects.filter(dedupe_key="finding:rollback").exists()


@pytest.mark.django_db
def test_webhook_route_stores_only_authorized_secret_references(
    notification_context, monkeypatch: pytest.MonkeyPatch
):
    admin, project = notification_context
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.workflow_secrets,
        "allowed_environment_names",
        ["TEST_WEBHOOK_URL", "TEST_WEBHOOK_SIGNING_KEY"],
    )
    route = save_route(
        actor_id=admin.pk,
        values={
            "project_id": project.pk,
            "name": "Secret-backed webhook",
            "channel": NotificationRoute.Channel.WEBHOOK,
            "webhook_url_secret_provider": "environment",
            "webhook_url_secret_name": "TEST_WEBHOOK_URL",
            "signing_secret_provider": "environment",
            "signing_secret_name": "TEST_WEBHOOK_SIGNING_KEY",
            "event_types": [NotificationRoute.EventType.NEW_VULNERABILITY],
            "minimum_severity": NotificationRoute.Severity.ALL,
            "summary_interval": NotificationRoute.SummaryInterval.NONE,
            "enabled": True,
        },
    )

    assert route.webhook_url_env == ""
    assert route.webhook_url_secret_provider == "environment"
    assert route.webhook_url_secret_name == "TEST_WEBHOOK_URL"
    assert route.signing_secret_provider == "environment"
    assert route.signing_secret_name == "TEST_WEBHOOK_SIGNING_KEY"
    assert "https://hooks.example.com" not in str(route.__dict__)
    assert "signing-value" not in str(route.__dict__)


@pytest.mark.django_db
def test_new_scanner_vulnerability_creates_one_project_event(notification_context):
    _admin, project = notification_context
    asset = Asset.objects.create(
        name="Private repository",
        kind=Asset.Kind.REPOSITORY,
        project=project,
    )
    now = timezone.now()
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="unit-test",
        status=ScanRun.Status.PARTIAL,
        started_at=now,
        finished_at=now,
    )
    finding = NormalizedFinding(
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="f" * 64,
        external_id="CVE-2026-1234",
        package_name="sample",
        package_version="1.0",
        severity="critical",
        title="Do not disclose this title",
        affected_range="",
        fixed_version="",
        source_path="private/path",
        line_number=12,
        evidence={"secret": "not allowed in notification"},
    )

    assert persist_findings(scan, [finding]) == 1
    assert persist_findings(scan, [finding]) == 0
    event = NotificationEvent.objects.get(event_type="new_vulnerability")
    saved_finding = Finding.objects.get(scan_run=scan)
    assert event.project_id == project.pk
    assert event.severity == NotificationEvent.Severity.CRITICAL
    assert event.payload == {
        "finding_id": saved_finding.pk,
        "asset_id": asset.pk,
        "scan_run_id": scan.pk,
        "vulnerability_id": "CVE-2026-1234",
    }
    assert "private/path" not in str(event.payload)
    assert "not allowed" not in str(event.payload)


@pytest.mark.django_db
def test_email_delivery_and_explicit_test_connection_are_audited(notification_context):
    admin, project = notification_context
    route = _email_route(admin, project)
    client = APIClient()
    client.force_authenticate(admin)

    event = record_event(
        event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
        dedupe_key="email:delivery",
        project_id=project.pk,
        severity=NotificationEvent.Severity.HIGH,
        payload={
            "finding_id": 7,
            "asset_id": 8,
            "scan_run_id": 9,
            "vulnerability_id": "CVE-2026-1234",
        },
    )
    assert event is not None
    with override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        EMAIL_HOST="smtp.example.com",
        EMAIL_PORT=587,
        DEFAULT_FROM_EMAIL="ciclosec@example.com",
    ):
        assert delivery.process_due_deliveries() == 1
        response = client.post(
            f"/api/admin/notifications/routes/{route.pk}/test/",
            {"confirm": True},
            format="json",
        )

    assert response.status_code == 200
    assert response.data["status"] == NotificationConnectionTest.Status.SUCCEEDED
    assert NotificationConnectionTest.objects.filter(
        route=route,
        requested_by=admin,
        status=NotificationConnectionTest.Status.SUCCEEDED,
    ).exists()
    assert NotificationDelivery.objects.get(event=event, route=route).status == (
        NotificationDelivery.Status.DELIVERED
    )
    assert NotificationAttempt.objects.filter(
        outcome=NotificationAttempt.Outcome.SUCCEEDED
    ).count() == 1
    assert len(mail.outbox) == 2
    assert "CVE-2026-1234" in mail.outbox[0].body


@pytest.mark.django_db
def test_failed_delivery_retries_to_dead_letter_without_leaking_error(
    notification_context, monkeypatch
):
    admin, project = notification_context
    route = _email_route(admin, project)
    event = record_event(
        event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
        dedupe_key="email:failed",
        project_id=project.pk,
        severity=NotificationEvent.Severity.HIGH,
        payload={
            "finding_id": 1,
            "asset_id": 2,
            "scan_run_id": 3,
            "vulnerability_id": "CVE-2026-1234",
        },
    )
    assert event is not None

    def fail(_route, _event):
        raise NotificationDeliveryError("email_transport_failed")

    monkeypatch.setattr(delivery, "send_notification", fail)
    for _ in range(delivery.MAX_ATTEMPTS):
        NotificationDelivery.objects.filter(event=event, route=route).update(
            next_attempt_at=timezone.now() - timedelta(seconds=1)
        )
        assert delivery.process_due_deliveries() == 1

    row = NotificationDelivery.objects.get(event=event, route=route)
    assert row.status == NotificationDelivery.Status.DEAD
    assert row.attempt_count == delivery.MAX_ATTEMPTS
    assert row.last_error_code == "email_transport_failed"
    assert NotificationAttempt.objects.filter(
        delivery=row,
        outcome=NotificationAttempt.Outcome.DEAD,
    ).count() == 1


@pytest.mark.django_db
def test_admin_route_api_hides_webhook_values_and_previews_fields(notification_context):
    admin, project = notification_context
    client = APIClient()
    response = client.post(
        "/api/admin/notifications/routes/",
        {
            "confirm": True,
            "project_id": project.pk,
            "name": "Signed webhook",
            "channel": "webhook",
            "webhook_url_env": "CICLOSEC_TEST_WEBHOOK_URL",
            "signing_secret_env": "CICLOSEC_TEST_WEBHOOK_SECRET",
            "event_types": ["new_vulnerability"],
            "enabled": True,
        },
        format="json",
    )
    assert response.status_code == 403
    client.force_authenticate(admin)
    invalid = client.post(
        "/api/admin/notifications/routes/",
        {
            "confirm": "true",
            "project_id": project.pk,
            "name": "Signed webhook",
            "channel": "webhook",
            "webhook_url_env": "CICLOSEC_TEST_WEBHOOK_URL",
            "signing_secret_env": "CICLOSEC_TEST_WEBHOOK_SECRET",
            "event_types": ["new_vulnerability"],
            "enabled": True,
        },
        format="json",
    )
    assert invalid.status_code == 400
    created = client.post(
        "/api/admin/notifications/routes/",
        {
            "confirm": True,
            "project_id": project.pk,
            "name": "Signed webhook",
            "channel": "webhook",
            "webhook_url_env": "CICLOSEC_TEST_WEBHOOK_URL",
            "signing_secret_env": "CICLOSEC_TEST_WEBHOOK_SECRET",
            "event_types": ["new_vulnerability"],
            "enabled": True,
        },
        format="json",
    )
    assert created.status_code == 201, created.data
    route_id = created.data["id"]
    assert "https://secret.example.com" not in str(created.data)
    assert "secret-value" not in str(created.data)
    preview = client.get(
        f"/api/admin/notifications/routes/{route_id}/preview/"
    )
    assert preview.status_code == 200
    assert "source_path" not in preview.data["fields_shared"]
    assert preview.data["event_types"] == ["new_vulnerability"]


@pytest.mark.django_db
def test_daily_summary_is_bounded_and_delivered(notification_context, monkeypatch):
    admin, project = notification_context
    route = _email_route(
        admin,
        project,
        name="Daily summary",
        summary_interval=NotificationRoute.SummaryInterval.DAILY,
    )
    now = timezone.now()
    NotificationRoute.objects.filter(pk=route.pk).update(
        last_summary_at=now - timedelta(days=2),
        next_summary_at=now - timedelta(seconds=1),
    )
    record_event(
        event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
        dedupe_key="daily:1",
        project_id=project.pk,
        severity=NotificationEvent.Severity.HIGH,
        payload={
            "finding_id": 1,
            "asset_id": 2,
            "scan_run_id": 3,
            "vulnerability_id": "CVE-2026-1234",
        },
    )
    sent = []
    monkeypatch.setattr(
        delivery,
        "send_notification",
        lambda selected_route, event: sent.append((selected_route.pk, event)),
    )

    assert delivery.process_due_deliveries() == 1
    summary = NotificationEvent.objects.get(event_type="summary")
    assert summary.payload["event_count"] == 1
    assert summary.payload["truncated"] is False
    assert sent[0][0] == route.pk
    assert sent[0][1].pk == summary.pk
