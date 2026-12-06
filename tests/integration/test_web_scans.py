"""Admission, reauthorization and persistence of web scan results."""

import hashlib
import threading
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.db import close_old_connections, connection, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, OpenAPIDocument, WebTarget
from ciclosec.assets.web_targets import update_web_target
from ciclosec.findings.models import Finding
from ciclosec.scanners import web_scans
from ciclosec.scanners.spectral import SpectralCleanupError, SpectralFinding, SpectralResult
from ciclosec.scanners.web_probes import ProbeCheck, ProbeFinding, ProbeResult
from ciclosec.scans.models import ScanRun
from ciclosec.scans.services import reserve_manual_scan_for_locked_asset

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


@pytest.fixture
def reserved() -> tuple[Asset, WebTarget, ScanRun, object]:
    actor = get_user_model().objects.create_user(username="probe-operator", is_staff=True)
    asset = Asset.objects.create(name="Verified", kind=Asset.Kind.WEB_SERVICE)
    target = WebTarget.objects.create(
        asset=asset,
        host="example.com",
        scheme="https",
        port=443,
        path_scope="/app",
        verified_at=timezone.now(),
        verified_until=timezone.now() + timedelta(days=1),
        verified_method=WebTarget.Method.DNS,
    )
    with transaction.atomic():
        locked = Asset.objects.select_for_update().get(pk=asset.pk)
        scan = reserve_manual_scan_for_locked_asset(locked, actor_id=actor.pk, channel="API")
    return asset, target, scan, actor


def _successful_probe(**kwargs: object) -> ProbeResult:
    authorize = kwargs["authorize"]
    with authorize():
        pass
    return ProbeResult(
        checks={"http": ProbeCheck("available", {"status": 200})},
        findings=[ProbeFinding("missing_header", "Header not observed: content-security-policy.")],
        warnings=["Only the negotiated TLS version is observed."],
    )


def test_web_scan_persists_safe_results_and_coverage(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    asset, _, scan, _ = reserved
    monkeypatch.setattr(web_scans, "probe_target", _successful_probe)
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.SUCCEEDED
    assert completed.metadata["web_checks"]["http"]["value"] == {"status": 200}
    assert completed.metadata["source_results"]["spectral"]["status"] == "skipped"
    assert Finding.objects.filter(asset=asset, source=Finding.Source.WEB_POSTURE).count() == 1
    from ciclosec.assets.services import get_asset_coverage

    assert get_asset_coverage()["counts"]["current"] == 1


def test_mcp_web_checks_return_only_validated_results(
    reserved: tuple[Asset, WebTarget, ScanRun, object],
) -> None:
    from mcp.server.mcpserver.exceptions import ToolError

    from ciclosec.mcp.server import get_web_checks

    _, _, scan, _ = reserved
    scan.metadata = {
        "web_checks": {"http": {"status": "available", "value": {"status": 200}}},
        "secret": "not returned",
    }
    scan.save(update_fields=["metadata"])
    result = get_web_checks(scan.pk)
    assert result.scan_id == scan.pk
    assert [check.model_dump() for check in result.checks] == [
        {"scan_id": scan.pk, "name": "http", "status": "available", "value": {"status": 200}}
    ]
    scan.metadata["web_checks"]["http"]["value"]["unexpected"] = "not returned"
    scan.save(update_fields=["metadata"])
    with pytest.raises(ToolError, match="invalid"):
        get_web_checks(scan.pk)


def test_web_running_cancellation_stops_before_next_probe_and_discards_results(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, scan, actor = reserved
    api = APIClient()
    api.force_authenticate(actor)

    def cancelled_probe(**kwargs: object) -> ProbeResult:
        response = api.post(f"/api/scans/{scan.pk}/cancel-web/", {"confirm": True}, format="json")
        assert response.status_code == 202
        with kwargs["authorize"]():
            pytest.fail("A new operation started after cancellation")
        return ProbeResult()

    monkeypatch.setattr(web_scans, "probe_target", cancelled_probe)
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.CANCELLED
    assert completed.metadata["cancel_requested_by_user_id"] == actor.pk
    assert not Finding.objects.filter(scan_run=scan).exists()


def test_web_cancellation_before_persistence_wins_over_success(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, scan, actor = reserved
    api = APIClient()
    api.force_authenticate(actor)

    def cancelled_probe(**kwargs: object) -> ProbeResult:
        result = _successful_probe(**kwargs)
        assert api.post(
            f"/api/scans/{scan.pk}/cancel-web/", {"confirm": True}, format="json"
        ).status_code == 202
        return result

    monkeypatch.setattr(web_scans, "probe_target", cancelled_probe)
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.CANCELLED
    assert not Finding.objects.filter(scan_run=scan).exists()


@pytest.mark.django_db(transaction=True)
def test_postgres_cancellation_during_guard_stops_before_next_operation(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Requires PostgreSQL row locks")
    _, _, scan, actor = reserved
    ready = threading.Event()
    release = threading.Event()
    results: list[ScanRun] = []
    errors: list[Exception] = []

    def probe(**kwargs: object) -> ProbeResult:
        with kwargs["authorize"]():
            ready.set()
            if not release.wait(5):
                raise TimeoutError("Cancellation request did not complete")
        with kwargs["authorize"]():
            pytest.fail("A new operation started after cancellation")
        return ProbeResult()

    def worker() -> None:
        close_old_connections()
        try:
            results.append(web_scans.scan_registered_web_target(scan.pk))
        except Exception as error:
            errors.append(error)
        finally:
            close_old_connections()

    monkeypatch.setattr(web_scans, "probe_target", probe)
    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert ready.wait(5)
        api = APIClient()
        api.force_authenticate(actor)
        response = api.post(f"/api/scans/{scan.pk}/cancel-web/", {"confirm": True}, format="json")
        assert response.status_code == 202
    finally:
        release.set()
        thread.join(10)
    assert not thread.is_alive() and not errors
    assert results[0].status == ScanRun.Status.CANCELLED
    assert not Finding.objects.filter(scan_run=scan).exists()


def test_queued_web_cancellation_requires_confirmation_and_is_audited(
    reserved: tuple[Asset, WebTarget, ScanRun, object],
) -> None:
    from django.contrib.admin.models import LogEntry

    _, _, scan, actor = reserved
    api = APIClient()
    api.force_authenticate(actor)
    url = f"/api/scans/{scan.pk}/cancel-web/"
    assert api.post(url, {}, format="json").status_code == 400
    response = api.post(url, {"confirm": True}, format="json")
    assert response.status_code == 200 and response.data["status"] == ScanRun.Status.CANCELLED
    scan.refresh_from_db()
    assert scan.started_at is None and scan.metadata["cancel_requested_by_user_id"] == actor.pk
    assert LogEntry.objects.filter(object_id=str(scan.pk), change_message__contains="WEB").exists()
    assert api.post(url, {"confirm": True}, format="json").status_code == 409


@pytest.mark.parametrize("change", ["expired", "disabled", "scope", "document"])
def test_queued_scan_rejects_changed_authorization(
    reserved: tuple[Asset, WebTarget, ScanRun, object],
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    asset, target, scan, actor = reserved
    if change == "expired":
        WebTarget.objects.filter(pk=target.pk).update(verified_until=timezone.now())
    elif change == "disabled":
        Asset.objects.filter(pk=asset.pk).update(enabled=False)
    elif change == "document":
        WebTarget.objects.filter(pk=target.pk).update(openapi_revision=1)
    else:
        update_web_target(
            target, actor_id=actor.pk,
            values={"host": target.host, "scheme": "https", "port": 443, "path_scope": "/other"},
        )
    monkeypatch.setattr(web_scans, "probe_target", lambda **_: pytest.fail("network probe ran"))
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.FAILED
    assert not Finding.objects.filter(scan_run=scan).exists()


def test_queued_web_schedule_rejects_a_different_authorized_source(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, _, scan, _ = reserved
    scan.metadata["scheduled_source"] = {"kind": "web_service", "host": "different.example"}
    scan.save(update_fields=["metadata"])
    monkeypatch.setattr(web_scans, "probe_target", lambda **_: pytest.fail("network probe ran"))
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.FAILED
    assert not Finding.objects.filter(scan_run=scan).exists()


def test_revocation_during_probe_discards_results(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    asset, _, scan, _ = reserved

    def revoked_probe(**kwargs: object) -> ProbeResult:
        result = _successful_probe(**kwargs)
        Asset.objects.filter(pk=asset.pk).update(enabled=False)
        return result

    monkeypatch.setattr(web_scans, "probe_target", revoked_probe)
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.FAILED
    assert not Finding.objects.filter(scan_run=scan).exists()
    assert ScanRun.Diagnostic.WEB_AUTHORIZATION_INVALID in completed.metadata["diagnostic_codes"]


def test_spectral_is_gated_and_persists_only_normalized_output(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    asset, target, scan, actor = reserved
    content = b'{"openapi":"3.0.3","paths":{}}'
    OpenAPIDocument.objects.create(
        target=target, content=content, sha256=hashlib.sha256(content).hexdigest(),
        target_revision=0, uploaded_by=actor
    )
    from ciclosec.assets.web_targets import web_scan_snapshot

    scan.metadata["web_source"] = web_scan_snapshot(target)
    scan.save(update_fields=["metadata"])
    monkeypatch.setattr(web_scans, "probe_target", _successful_probe)
    config = web_scans.get_effective_config()
    config.docker.enabled = True
    config.docker.allow_local_daemon = True
    monkeypatch.setattr(web_scans, "get_effective_config", lambda: config)
    monkeypatch.setattr(
        web_scans, "scan_openapi",
        lambda value, **_: SpectralResult(
            "6.15.0", (SpectralFinding("ciclosec-info", "ERROR", (0, 0, 0, 1), "Spectral rule"),)
        ),
    )
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.SUCCEEDED
    assert completed.metadata["source_results"]["spectral"]["finding_count"] == 1
    assert Finding.objects.filter(asset=asset, source=Finding.Source.SPECTRAL).count() == 1
    assert content.decode() not in str(completed.metadata)


def test_spectral_not_run_without_docker_authorization(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, target, scan, actor = reserved
    content = b"{}"
    OpenAPIDocument.objects.create(
        target=target, content=content, sha256=hashlib.sha256(content).hexdigest(),
        target_revision=0, uploaded_by=actor
    )
    from ciclosec.assets.web_targets import web_scan_snapshot

    scan.metadata["web_source"] = web_scan_snapshot(target)
    scan.save(update_fields=["metadata"])
    monkeypatch.setattr(web_scans, "probe_target", _successful_probe)
    config = web_scans.get_effective_config()
    config.docker.allow_local_daemon = False
    monkeypatch.setattr(web_scans, "get_effective_config", lambda: config)
    monkeypatch.setattr(web_scans, "scan_openapi", lambda *_args, **_kw: pytest.fail("Docker used"))
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.PARTIAL
    assert completed.metadata["source_results"]["spectral"]["status"] == "unavailable"


def test_spectral_cleanup_failure_does_not_confirm_cancellation(
    reserved: tuple[Asset, WebTarget, ScanRun, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, target, scan, actor = reserved
    content = b'{"openapi":"3.0.3","paths":{}}'
    OpenAPIDocument.objects.create(
        target=target, content=content, sha256=hashlib.sha256(content).hexdigest(),
        target_revision=0, uploaded_by=actor,
    )
    from ciclosec.assets.web_targets import web_scan_snapshot

    scan.metadata["web_source"] = web_scan_snapshot(target)
    scan.save(update_fields=["metadata"])
    monkeypatch.setattr(web_scans, "probe_target", _successful_probe)
    config = web_scans.get_effective_config()
    config.docker.enabled = True
    config.docker.allow_local_daemon = True
    monkeypatch.setattr(web_scans, "get_effective_config", lambda: config)
    api = APIClient()
    api.force_authenticate(actor)

    def fail_cleanup(*_args: object, **_kwargs: object) -> None:
        assert api.post(
            f"/api/scans/{scan.pk}/cancel-web/", {"confirm": True}, format="json"
        ).status_code == 202
        raise SpectralCleanupError("cleanup failed")

    monkeypatch.setattr(web_scans, "scan_openapi", fail_cleanup)
    completed = web_scans.scan_registered_web_target(scan.pk)
    assert completed.status == ScanRun.Status.FAILED
    assert completed.metadata["cancel_requested_by_user_id"] == actor.pk
    assert "cleanup could not be confirmed" in completed.error_summary


@pytest.mark.django_db(transaction=True)
def test_postgres_authorization_guard_serializes_revocation(
    reserved: tuple[Asset, WebTarget, ScanRun, object],
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Requires PostgreSQL row locks")
    asset, _, scan, _ = reserved
    ready = threading.Event()
    done = threading.Event()
    errors: list[Exception] = []

    def disable() -> None:
        try:
            ready.set()
            Asset.objects.filter(pk=asset.pk).update(enabled=False)
        except Exception as error:
            errors.append(error)
        finally:
            done.set()
            connection.close()

    with web_scans._authorized_target(asset.pk, scan.metadata["web_source"]):
        thread = threading.Thread(target=disable)
        thread.start()
        assert ready.wait(2)
        assert not done.wait(0.5)
    thread.join(5)
    assert done.is_set() and not errors
    with pytest.raises(web_scans.WebAuthorizationError):
        with web_scans._authorized_target(asset.pk, scan.metadata["web_source"]):
            pass
