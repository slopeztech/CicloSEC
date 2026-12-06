"""IP authorization, inventory, and cancellation boundaries."""

import threading
import time
from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.ip_targets import (
    ip_scan_snapshot,
    set_ip_authorization,
    update_ip_target,
    validate_address,
    validate_ip_scope,
)
from ciclosec.assets.models import Asset, IPAuthorizationEvent, IPTarget
from ciclosec.assets.services import get_asset_coverage
from ciclosec.mcp.server import get_ip_target, list_ip_ports
from ciclosec.scanners.ip_ports import TCPObservation
from ciclosec.scanners.ip_scans import scan_registered_ip_target
from ciclosec.scanners.process import ScannerCancelled
from ciclosec.scans.models import ScanRun

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.1",
        "224.0.0.1", "255.255.255.255", "8.8.8.0/24", "8.8.8.8-8.8.8.9",
        "::1", "fc00::1", "ff02::1", "::ffff:8.8.8.8", "64:ff9b::808:808",
        "2001:db8::1", "2002:0808:0808::1", "3fff::1", "fe80::1%1", "example.com",
    ],
)
def test_special_and_non_literal_addresses_are_rejected(address: str) -> None:
    with pytest.raises(ValueError):
        validate_address(address)


def test_public_addresses_and_bounded_explicit_ports() -> None:
    assert validate_address("8.8.8.8") == "8.8.8.8"
    assert validate_address("2606:4700:4700::1111") == "2606:4700:4700::1111"
    scope = dict(
        address="8.8.8.8", ports=[443, 80], max_ports=32, timeout_seconds=300,
        interval_seconds=3600, port_delay_seconds=1,
    )
    assert validate_ip_scope(**scope)["ports"] == [80, 443]
    all_ports = list(range(1, 65536))
    assert len(
        validate_ip_scope(**{**scope, "ports": all_ports, "max_ports": 65535})["ports"]
    ) == 65535
    for ports in ([], [0], [65536], [80, 80], [True], list(range(1, 34))):
        with pytest.raises(ValueError):
            validate_ip_scope(**{**scope, "ports": ports})
    for field in ("max_ports", "timeout_seconds", "interval_seconds", "port_delay_seconds"):
        with pytest.raises(ValueError):
            validate_ip_scope(**{**scope, field: True})


@pytest.mark.usefixtures("configuration_state")
def test_queued_ip_schedule_rejects_a_different_authorized_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    target = IPTarget.objects.create(
        asset=asset, address="8.8.8.8", ports=[443], max_ports=1,
        authorized_at=timezone.now(), authorized_until=timezone.now() + timedelta(days=1),
    )
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="tcp-inventory",
        metadata={"ip_source": ip_scan_snapshot(target), "scheduled_source": {"ports": [80]}},
    )
    monkeypatch.setattr(
        "ciclosec.scanners.ip_scans.scan_tcp_port", lambda **_: pytest.fail("network probe ran")
    )
    completed = scan_registered_ip_target(scan.pk)
    assert completed.status == ScanRun.Status.FAILED
    assert not completed.ports.exists()


def test_authorization_and_scope_changes_are_audited() -> None:
    admin = get_user_model().objects.create_superuser(username="ip-admin", password="unused")
    operator = get_user_model().objects.create_user(username="ip-operator", is_staff=True)
    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    target = IPTarget.objects.create(asset=asset, address="8.8.8.8", ports=[80, 443])
    with pytest.raises(PermissionDenied):
        set_ip_authorization(
            asset_id=asset.pk, actor=operator, reference="ticket-1",
            expected_revision=0, enabled=True,
        )
    target = set_ip_authorization(
        asset_id=asset.pk, actor=admin, reference="ticket-1", expected_revision=0, enabled=True,
    )
    assert target.is_authorized
    assert target.authorized_until - target.authorized_at == timedelta(days=30)
    snapshot = ip_scan_snapshot(target)
    target.authorized_until = timezone.now() - timedelta(seconds=1)
    assert not target.is_authorized
    target.refresh_from_db()
    values = dict(
        address=target.address, ports=[443], max_ports=32, timeout_seconds=300,
        interval_seconds=3600, port_delay_seconds=1,
    )
    target = update_ip_target(target, values=values, actor_id=admin.pk, expected_revision=0)
    assert not target.is_authorized
    assert target.source_revision == 1
    assert ip_scan_snapshot(target) != snapshot
    assert list(
        IPAuthorizationEvent.objects.order_by("id").values_list("outcome", flat=True)
    ) == ["authorized", "scope_changed"]
    with pytest.raises(ValueError):
        set_ip_authorization(
            asset_id=asset.pk, actor=admin, reference="ticket-1",
            expected_revision=0, enabled=True,
        )
    with pytest.raises(ValueError):
        update_ip_target(target, values=values, actor_id=admin.pk, expected_revision=0)
    with pytest.raises(ValueError):
        set_ip_authorization(
            asset_id=asset.pk, actor=admin, reference="not a ticket",
            expected_revision=1, enabled=True,
        )
    target = set_ip_authorization(
        asset_id=asset.pk, actor=admin, reference="ticket-2", expected_revision=1, enabled=True,
    )
    target = set_ip_authorization(
        asset_id=asset.pk, actor=admin, reference="", expected_revision=1, enabled=False,
    )
    assert not target.is_authorized
    assert IPAuthorizationEvent.objects.filter(outcome="revoked").exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_ip_lifecycle_and_inventory_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    operator = get_user_model().objects.create_superuser(username="ip-ui", password="unused")
    api = APIClient()
    api.force_authenticate(operator)
    asset = api.post(
        "/api/assets/", {"name": "IP", "kind": "ip_address"}, format="json"
    )
    assert asset.status_code == 201
    target = api.post("/api/ip-targets/", {
        "asset": asset.data["id"], "address": "8.8.8.8", "ports": [80, 443],
        "port_delay_seconds": 1,
    }, format="json")
    assert target.status_code == 201, target.data
    target_id = target.data["id"]
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    assert api.post("/api/scans/", {"asset": asset.data["id"]}, format="json").status_code == 400
    path = f"/api/ip-targets/{target_id}/authorization/"
    assert api.post(path, {
        "operation": "authorize", "source_revision": 0, "reference": "CHG-123",
    }, format="json").status_code == 400
    assert api.post(path, {
        "operation": "authorize", "source_revision": 0, "reference": "CHG-123", "confirm": True,
    }, format="json").status_code == 200
    dispatched: list[int] = []
    monkeypatch.setattr("ciclosec.scans.api.views.scan_ip_target_task.delay", dispatched.append)
    requested = api.post("/api/scans/", {"asset": asset.data["id"]}, format="json")
    assert requested.status_code == 202, requested.data
    scan_id = requested.data["id"]
    assert dispatched == [scan_id]
    monkeypatch.setattr("ciclosec.scanners.ip_scans.time.sleep", lambda _: None)
    monkeypatch.setattr(
        "ciclosec.scanners.ip_scans.scan_tcp_port",
        lambda **kw: TCPObservation(
            port=kw["port"], state="open", service="http", detection="table"
        ),
    )
    scan = scan_registered_ip_target(scan_id)
    assert scan.status == ScanRun.Status.SUCCEEDED
    assert scan.findings.count() == 0
    assert get_asset_coverage()["counts"]["current"] == 1
    response = api.get(f"/api/scans/{scan_id}/ports/?limit=1&offset=1")
    assert response.status_code == 200
    assert response.data["total"] == 2 and response.data["items"][0]["port"] == 443
    assert get_ip_target(asset.data["id"]).port_count == 2
    assert list_ip_ports(scan_id, limit=1, offset=0).items[0].port == 80
    history = api.get(f"/api/ip-targets/{target_id}/history/").data
    assert history["total"] == 1
    event = api.get(f"/api/ip-targets/{target_id}/history/{history['items'][0]['id']}/")
    assert event.status_code == 200 and event.data["scope"]["ports"] == [80, 443]
    assert api.post("/api/scans/", {"asset": asset.data["id"]}, format="json").status_code == 400
    client = Client()
    client.force_login(operator)
    assert client.get(f"/assets/{asset.data['id']}/").status_code == 200
    assert client.get(f"/history/{scan_id}/").status_code == 200


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_running_scan_cancellation_is_audited_and_stops_before_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_superuser(username="ip-cancel", password="unused")
    api = APIClient()
    api.force_authenticate(admin)
    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(asset=asset, address="8.8.4.4", ports=[80])
    set_ip_authorization(
        asset_id=asset.pk, actor=admin, reference="CHG-123", expected_revision=0, enabled=True,
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    monkeypatch.setattr("ciclosec.scans.api.views.scan_ip_target_task.delay", lambda _: None)
    response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
    assert response.status_code == 202, response.data
    scan_id = response.data["id"]

    def fake_port(**kwargs: object) -> TCPObservation:
        cancelled = api.post(f"/api/scans/{scan_id}/cancel-ip/", {"confirm": True}, format="json")
        assert cancelled.status_code == 202
        assert ScanRun.objects.get(pk=scan_id).status == ScanRun.Status.RUNNING
        assert kwargs["cancel_check"]()
        return TCPObservation(port=80, state="closed")

    monkeypatch.setattr("ciclosec.scanners.ip_scans.scan_tcp_port", fake_port)
    scan = scan_registered_ip_target(scan_id)
    assert scan.status == ScanRun.Status.CANCELLED, scan.error_summary
    assert scan.finished_at is not None
    assert scan.ports.count() == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_changed_scope_prevents_network_and_cooldown_survives_target_recreation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_superuser(username="ip-stale", password="unused")
    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    target = IPTarget.objects.create(asset=asset, address="8.8.8.8", ports=[80])
    target = set_ip_authorization(
        asset_id=asset.pk, actor=admin, reference="CHG-123", expected_revision=0, enabled=True,
    )
    api = APIClient()
    api.force_authenticate(admin)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    monkeypatch.setattr("ciclosec.scans.api.views.scan_ip_target_task.delay", lambda _: None)
    response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
    assert response.status_code == 202
    update_ip_target(
        target, values={
            "address": target.address, "ports": [443], "max_ports": 32, "timeout_seconds": 300,
            "interval_seconds": 3600, "port_delay_seconds": 1,
        }, actor_id=admin.pk, expected_revision=0,
    )
    monkeypatch.setattr(
        "ciclosec.scanners.ip_scans.scan_tcp_port",
        lambda **_: pytest.fail("Changed scope must never contact the network"),
    )
    scan = scan_registered_ip_target(response.data["id"])
    assert scan.status == ScanRun.Status.FAILED
    target.refresh_from_db()
    target.delete()
    replacement = Asset.objects.create(name="Replacement", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(asset=replacement, address="8.8.8.8", ports=[443])
    set_ip_authorization(
        asset_id=replacement.pk, actor=admin, reference="CHG-456",
        expected_revision=0, enabled=True,
    )
    assert api.post("/api/scans/", {"asset": replacement.pk}, format="json").status_code == 400


@pytest.mark.usefixtures("configuration_state")
def test_dashboard_can_register_an_explicit_port_range() -> None:
    admin = get_user_model().objects.create_superuser(username="ip-form", password="unused")
    client = Client()
    client.force_login(admin)
    response = client.post("/assets/new/?kind=ip_address", {
        "name": "IP dashboard", "environment": "unknown", "exposure": "internet_facing",
        "enabled": "on", "address": "8.8.8.8", "ports": "80,443-445", "max_ports": "32",
        "timeout_seconds": "300", "interval_seconds": "3600", "port_delay_seconds": "1",
    })
    assert response.status_code == 302, response.content
    target = IPTarget.objects.get(address="8.8.8.8")
    assert target.ports == [80, 443, 444, 445]
    assert not target.is_authorized


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_postgres_cancellation_interrupts_running_port_without_asset_lock_deadlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Requires PostgreSQL row locks")
    admin = get_user_model().objects.create_superuser(username="ip-lock-test", password="unused")
    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(asset=asset, address="8.8.8.8", ports=[80])
    set_ip_authorization(
        asset_id=asset.pk, actor=admin, reference="CHG-123", expected_revision=0, enabled=True,
    )
    api = APIClient()
    api.force_authenticate(admin)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    monkeypatch.setattr("ciclosec.scans.api.views.scan_ip_target_task.delay", lambda _: None)
    response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
    assert response.status_code == 202
    scan_id = response.data["id"]
    started = threading.Event()
    errors: list[Exception] = []

    def fake_port(**kwargs: object) -> TCPObservation:
        started.set()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if kwargs["cancel_check"]():
                raise ScannerCancelled("stopped")
            time.sleep(0.05)
        raise AssertionError("Cancellation did not reach the scanner")

    def worker() -> None:
        try:
            scan_registered_ip_target(scan_id)
        except Exception as error:
            errors.append(error)
        finally:
            connection.close()

    monkeypatch.setattr("ciclosec.scanners.ip_scans.scan_tcp_port", fake_port)
    thread = threading.Thread(target=worker)
    thread.start()
    assert started.wait(5)
    cancelled = api.post(f"/api/scans/{scan_id}/cancel-ip/", {"confirm": True}, format="json")
    assert cancelled.status_code == 202
    thread.join(10)
    assert not thread.is_alive() and not errors
    assert ScanRun.objects.get(pk=scan_id).status == ScanRun.Status.CANCELLED
