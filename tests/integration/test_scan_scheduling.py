"""Opt-in scheduling and its authorization boundaries."""

import os
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest
from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.db import (
    DatabaseError,
    IntegrityError,
    close_old_connections,
    connection,
    connections,
    transaction,
)
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import (
    Asset,
    ContainerImage,
    IPScanRateLimit,
    IPTarget,
    Repository,
    WebTarget,
)
from ciclosec.assets.services import update_container_image_source
from ciclosec.common.config import CicloSecConfig, DockerImageConfig
from ciclosec.scanners import services, tasks
from ciclosec.scans.models import ScanRun, ScanSchedule
from ciclosec.scans.scheduling import process_schedule, source_fingerprint, source_snapshot

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state"),
]


def test_beat_registers_opt_in_schedule_polling() -> None:
    from ciclosec.project.celery import app

    entry = app.conf.beat_schedule["process-scan-schedules"]
    assert entry["task"] == "ciclosec.scanners.tasks.process_scan_schedules_task"
    assert entry["schedule"] == timedelta(minutes=1)


def test_beat_loads_persisted_schedule_and_removes_disabled_entries(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from celery import Celery
    from celery.beat import Service
    from django.conf import settings

    from ciclosec.common.config import IntelligenceProviderConfig
    from ciclosec.common.models import ConfigurationState
    from ciclosec.project.celery import app

    base = CicloSecConfig()
    base.intelligence.providers["nvd"] = IntelligenceProviderConfig(
        enabled=True, refresh_interval="6h"
    )
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", base)
    test_app = Celery(
        "test-settings-beat", broker="memory://", backend="cache+memory://", set_as_current=False
    )
    test_app.conf.result_expires = None
    service = Service(
        app=test_app,
        scheduler_cls=app.conf.beat_scheduler,
        schedule_filename=str(tmp_path / "beat-schedule"),
    )
    scheduler = service.get_scheduler()
    try:
        assert scheduler.schedule["sync-nvd"].schedule.run_every == timedelta(hours=6)
        ConfigurationState.objects.filter(pk=1).update(
            revision=1,
            overrides={
                "intelligence.providers.nvd.enabled": False,
                "intelligence.providers.osv.enabled": True,
                "intelligence.providers.osv.refresh_interval": "3h",
            },
        )
        assert "sync-nvd" in scheduler.schedule
        assert "sync-osv" not in scheduler.schedule
    finally:
        scheduler.close()
    scheduler = service.get_scheduler()
    try:
        assert "sync-nvd" not in scheduler.schedule
        assert scheduler.schedule["sync-osv"].schedule.run_every == timedelta(hours=3)
        assert "process-scan-schedules" in scheduler.schedule
    finally:
        scheduler.close()


def test_beat_fails_closed_when_persisted_configuration_is_missing(tmp_path) -> None:
    from celery import Celery
    from celery.beat import Service

    from ciclosec.common.models import ConfigurationState
    from ciclosec.project.celery import app

    ConfigurationState.objects.filter(pk=1).delete()
    test_app = Celery(
        "test-missing-beat", broker="memory://", backend="cache+memory://", set_as_current=False
    )
    service = Service(
        app=test_app,
        scheduler_cls=app.conf.beat_scheduler,
        schedule_filename=str(tmp_path / "beat-schedule"),
    )
    with pytest.raises(ConfigurationState.DoesNotExist):
        service.get_scheduler()
    assert not list(tmp_path.iterdir())


def test_beat_reports_only_observed_ticks_and_keeps_startup_revision(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from celery import Celery
    from celery.beat import PersistentScheduler, Service

    from ciclosec.common.models import BeatObservation, ConfigurationState
    from ciclosec.project import beat
    from ciclosec.project.celery import app

    clock = [100.0]
    start = timezone.now()
    monkeypatch.setattr(beat, "monotonic", lambda: clock[0])
    monkeypatch.setattr(beat.timezone, "now", lambda: start + timedelta(seconds=clock[0] - 100))
    monkeypatch.setattr(PersistentScheduler, "tick", lambda *_a, **_kw: 1.0)
    test_app = Celery(
        "test-beat-heartbeat", broker="memory://", backend="cache+memory://", set_as_current=False
    )
    service = Service(
        app=test_app,
        scheduler_cls=app.conf.beat_scheduler,
        schedule_filename=str(tmp_path / "beat-schedule"),
    )
    scheduler = service.get_scheduler()
    try:
        assert not BeatObservation.objects.exists()
        assert scheduler.tick() == 1.0
        observation = BeatObservation.objects.get()
        assert observation.revision == 0
        first_seen = observation.last_seen_at
        ConfigurationState.objects.filter(pk=1).update(revision=1)
        clock[0] += 19
        scheduler.tick()
        observation.refresh_from_db()
        assert observation.last_seen_at == first_seen
        clock[0] += 2
        scheduler.tick()
        observation.refresh_from_db()
        assert observation.revision == 0
        assert observation.last_seen_at > first_seen
        assert BeatObservation.objects.count() == 1
    finally:
        scheduler.close()


def test_beat_does_not_dispatch_if_observation_cannot_be_recorded(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from celery import Celery
    from celery.beat import PersistentScheduler, Service
    from django.db import DatabaseError

    from ciclosec.common.models import BeatObservation
    from ciclosec.project.celery import app

    test_app = Celery(
        "test-beat-error", broker="memory://", backend="cache+memory://", set_as_current=False
    )
    service = Service(
        app=test_app,
        scheduler_cls=app.conf.beat_scheduler,
        schedule_filename=str(tmp_path / "beat-schedule"),
    )
    scheduler = service.get_scheduler()
    monkeypatch.setattr(
        BeatObservation.objects,
        "update_or_create",
        lambda **_kwargs: (_ for _ in ()).throw(DatabaseError("synthetic error")),
    )
    monkeypatch.setattr(
        PersistentScheduler,
        "tick",
        lambda *_a, **_kw: pytest.fail("Must not dispatch"),
    )
    try:
        with pytest.raises(DatabaseError):
            scheduler.tick()
    finally:
        scheduler.close()


def test_beat_scheduler_is_lazy_before_django_migrations(tmp_path) -> None:
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "ciclosec.project.settings",
        "CICLOSEC_CONFIG_PATH": str(
            Path(__file__).resolve().parents[2] / "config" / "ciclosec.yaml.example"
        ),
        "CICLOSEC_DATABASE_URL": f"sqlite:///{(tmp_path / 'empty.sqlite3').as_posix()}",
        "CICLOSEC_GITHUB_TOKEN": "test-token",
    }
    script = """
import django
django.setup()
from celery.beat import Service
from django.core.management import call_command
from django.db import DatabaseError
from pathlib import Path
from ciclosec.project.celery import app
service = Service(app=app, scheduler_cls=app.conf.beat_scheduler,
                  schedule_filename="beat-before-migration")
service.get_scheduler(lazy=True)
try:
    service.get_scheduler()
except DatabaseError:
    pass
else:
    raise AssertionError("Beat must fail closed before configuration migration")
assert not list(Path(".").glob("beat-before-migration*"))
call_command("migrate", verbosity=0, interactive=False)
scheduler = service.get_scheduler()
try:
    assert "process-scan-schedules" in scheduler.schedule
finally:
    scheduler.close()
print("lazy scheduler initialized")
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(tmp_path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert "lazy scheduler initialized" in result.stdout


def test_beat_loads_persisted_schedule_in_separate_process(tmp_path) -> None:
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "ciclosec.project.settings",
        "CICLOSEC_CONFIG_PATH": str(
            Path(__file__).resolve().parents[2] / "config" / "ciclosec.yaml.example"
        ),
        "CICLOSEC_DATABASE_URL": f"sqlite:///{(tmp_path / 'beat.sqlite3').as_posix()}",
        "CICLOSEC_GITHUB_TOKEN": "test-token",
    }
    setup = """
import django
django.setup()
from django.core.management import call_command
from ciclosec.common.models import ConfigurationState
call_command("migrate", verbosity=0, interactive=False)
ConfigurationState.objects.filter(pk=1).update(
    revision=1,
    overrides={"intelligence.providers.nvd.enabled": True,
               "intelligence.providers.nvd.refresh_interval": "2h"})
"""
    subprocess.run(
        [sys.executable, "-c", setup],
        cwd=str(tmp_path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    load = """
import sys
import django
django.setup()
from datetime import timedelta
from celery.beat import Service
from celery.beat import PersistentScheduler
from ciclosec.common.models import BeatObservation
from ciclosec.project.celery import app
service = Service(app=app, scheduler_cls=app.conf.beat_scheduler, schedule_filename=sys.argv[1])
scheduler = service.get_scheduler()
try:
    assert scheduler.schedule["sync-nvd"].schedule.run_every == timedelta(hours=2)
    PersistentScheduler.tick = lambda self: 1.0
    scheduler.tick()
    assert BeatObservation.objects.get().revision == 1
    print("persisted schedule loaded")
finally:
    scheduler.close()
"""
    result = subprocess.run(
        [sys.executable, "-c", load, str(tmp_path / "beat-schedule")],
        cwd=str(tmp_path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert "persisted schedule loaded" in result.stdout
    verify = """
import django
django.setup()
from ciclosec.common.models import BeatObservation
observation = BeatObservation.objects.get()
assert observation.revision == 1
print("observation persisted")
"""
    observed = subprocess.run(
        [sys.executable, "-c", verify],
        cwd=str(tmp_path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert "observation persisted" in observed.stdout


@pytest.fixture
def scheduling_case(monkeypatch: pytest.MonkeyPatch) -> tuple[Asset, APIClient, list[int]]:
    from django.conf import settings

    config = CicloSecConfig()
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    user = get_user_model().objects.create_user(username="admin", is_staff=True)
    client = APIClient()
    client.force_authenticate(user=user)
    sent: list[int] = []
    monkeypatch.setattr(tasks, "scan_repository_task", SimpleNamespace(delay=sent.append))
    return asset, client, sent


def enable(client: APIClient, asset: Asset) -> object:
    url = f"/api/assets/{asset.pk}/scan-schedule/"
    current = client.get(url)
    fingerprint = current.data.get("source_fingerprint") if current.status_code == 200 else ""
    return client.post(
        url,
        {"enabled": True, "confirm": True, "source_fingerprint": fingerprint},
        format="json",
    )


@pytest.mark.parametrize("kind", [Asset.Kind.DOMAIN, Asset.Kind.WEB_SERVICE, Asset.Kind.IP_ADDRESS])
def test_network_schedule_requires_opt_in_and_rechecks_authorization(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    asset = Asset.objects.create(name="authorized target", kind=kind)
    if kind == Asset.Kind.IP_ADDRESS:
        target = IPTarget.objects.create(
            asset=asset, address="8.8.8.8", ports=[443], max_ports=1,
            authorized_at=timezone.now(), authorized_until=timezone.now() + timedelta(days=2),
        )
        task_name = "scan_ip_target_task"
    else:
        target = WebTarget.objects.create(
            asset=asset, host="example.com",
            scheme="https" if kind == Asset.Kind.WEB_SERVICE else "",
            port=443 if kind == Asset.Kind.WEB_SERVICE else None,
            path_scope="/" if kind == Asset.Kind.WEB_SERVICE else "",
            verified_at=timezone.now(), verified_until=timezone.now() + timedelta(days=2),
            verified_method=WebTarget.Method.DNS,
        )
        task_name = "scan_web_target_task"
    sent: list[int] = []
    monkeypatch.setattr(tasks, task_name, SimpleNamespace(delay=sent.append))
    user = get_user_model().objects.create_superuser(username="network-admin", password="unused")
    client = APIClient()
    client.force_authenticate(user=user)
    browser = Client()
    browser.force_login(user)
    page = browser.get(f"/assets/{asset.pk}/")
    assert page.status_code == 200
    assert b"source_fingerprint" in page.content
    assert ("8.8.8.8" if kind == Asset.Kind.IP_ADDRESS else "example.com") in page.content.decode()

    assert not ScanSchedule.objects.filter(asset=asset).exists() and not sent
    response = enable(client, asset)
    assert response.status_code == 202
    assert len(sent) == 1
    scan = ScanRun.objects.get(pk=sent[0])
    assert scan.metadata["scheduled_source"] == source_snapshot(asset)
    scan.status = ScanRun.Status.SUCCEEDED
    scan.finished_at = timezone.now() - timedelta(days=2)
    scan.save(update_fields=["status", "finished_at"])
    schedule = ScanSchedule.objects.get(asset=asset)
    schedule.activated_at = scan.finished_at - timedelta(seconds=1)
    schedule.save(update_fields=["activated_at"])
    if kind == Asset.Kind.IP_ADDRESS:
        process_schedule(asset.pk)
        assert len(sent) == 1
        schedule.refresh_from_db()
        assert not schedule.paused_reason
        IPScanRateLimit.objects.filter(address=target.address).update(next_allowed_at=timezone.now())
    process_schedule(asset.pk)
    assert len(sent) == 2
    next_scan = ScanRun.objects.get(pk=sent[1])
    next_scan.status = ScanRun.Status.SUCCEEDED
    next_scan.finished_at = timezone.now() - timedelta(days=2)
    next_scan.save(update_fields=["status", "finished_at"])
    if kind == Asset.Kind.IP_ADDRESS:
        IPTarget.objects.filter(pk=target.pk).update(authorized_until=timezone.now())
    else:
        WebTarget.objects.filter(pk=target.pk).update(verified_until=timezone.now())
    process_schedule(asset.pk)
    schedule.refresh_from_db()
    assert schedule.paused_reason == "invalid_source"
    assert len(sent) == 2


def test_ip_schedule_cannot_be_enabled_by_non_superuser(monkeypatch: pytest.MonkeyPatch) -> None:
    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(
        asset=asset, address="8.8.8.8", ports=[443], max_ports=1,
        authorized_at=timezone.now(), authorized_until=timezone.now() + timedelta(days=1),
    )
    user = get_user_model().objects.create_user(username="operator", is_staff=True)
    client = APIClient()
    client.force_authenticate(user=user)
    sent: list[int] = []
    monkeypatch.setattr(tasks, "scan_ip_target_task", SimpleNamespace(delay=sent.append))
    assert enable(client, asset).status_code == 403
    assert not sent and not ScanSchedule.objects.filter(asset=asset).exists()


def test_ip_schedule_rechecks_superuser_after_operator_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.api import views

    asset = Asset.objects.create(name="IP", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(
        asset=asset, address="8.8.8.8", ports=[443], max_ports=1,
        authorized_at=timezone.now(), authorized_until=timezone.now() + timedelta(days=1),
    )
    user = get_user_model().objects.create_superuser(username="admin-revoked", password="unused")
    client = APIClient()
    client.force_authenticate(user=user)
    original = views.lock_project_operator

    def revoke(actor: object, asset_id: int) -> None:
        original(actor, asset_id)
        get_user_model().objects.filter(pk=user.pk).update(is_superuser=False)

    monkeypatch.setattr(views, "lock_project_operator", revoke)
    assert enable(client, asset).status_code == 403
    assert not ScanSchedule.objects.filter(asset=asset).exists()
    assert not ScanRun.objects.filter(asset=asset).exists()


@pytest.mark.parametrize("role", ["anonymous", "inactive", "reader", "operator", "superuser"])
@pytest.mark.parametrize("channel", ["web", "api"])
@pytest.mark.parametrize("operation", ["request", "schedule", "cancel"])
def test_scan_operation_role_matrix(
    monkeypatch: pytest.MonkeyPatch, role: str, channel: str, operation: str
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="fixture")
    sent: list[int] = []
    stub = SimpleNamespace(delay=sent.append)
    monkeypatch.setattr(tasks, "scan_repository_task", stub)
    monkeypatch.setattr(scan_views, "scan_repository_task", stub)
    actor = None
    if role != "anonymous":
        actor = get_user_model().objects.create_user(
            username=role,
            is_active=role != "inactive",
            is_staff=role == "operator",
            is_superuser=role == "superuser",
        )
    client = APIClient() if channel == "api" else Client()
    if actor is not None:
        if channel == "api":
            client.force_authenticate(actor)
        else:
            client.force_login(actor)
    scan = (
        ScanRun.objects.create(asset=asset, scanner_name="fixture")
        if operation == "cancel"
        else None
    )
    if operation == "request":
        path = "/api/scans/" if channel == "api" else f"/assets/{asset.pk}/scan/"
        data = {"asset": asset.pk}
    elif operation == "schedule":
        path = (
            f"/api/assets/{asset.pk}/scan-schedule/"
            if channel == "api"
            else f"/assets/{asset.pk}/schedule/"
        )
        data = {
            "enabled": True if channel == "api" else "true",
            "confirm": True if channel == "api" else "true",
            "source_fingerprint": source_fingerprint(source_snapshot(asset)),
        }
    else:
        assert scan is not None
        path = (
            f"/api/scans/{scan.pk}/cancel-queued/"
            if channel == "api"
            else f"/history/{scan.pk}/cancel/"
        )
        data = {"confirm": True if channel == "api" else "true"}

    if channel == "api":
        response = client.post(path, data, format="json")
    else:
        response = client.post(path, data)
    allowed = role in {"operator", "superuser"}
    if channel == "api":
        expected = (200 if operation == "cancel" else 202) if allowed else 403
    else:
        expected = 302 if allowed or role in {"anonymous", "inactive"} else 403
    assert response.status_code == expected
    assert LogEntry.objects.count() == int(allowed)
    if operation == "cancel":
        assert scan is not None
        scan.refresh_from_db()
        assert scan.status == (ScanRun.Status.CANCELLED if allowed else ScanRun.Status.QUEUED)
        assert not sent
    else:
        assert ScanRun.objects.filter(asset=asset).count() == int(allowed)
        assert len(sent) == int(allowed)


def schedule_audit_setup(monkeypatch: pytest.MonkeyPatch, kind: str = "repository"):
    from django.conf import settings

    config = CicloSecConfig()
    config.scanning.execution.allow_repository_scanners_with_network = True
    config.docker.enabled = True
    config.docker.allow_local_daemon = True
    config.docker.images = [DockerImageConfig(reference="private-image:local")]
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="schedule-operator", is_staff=True)
    asset = Asset.objects.create(
        name="private-asset",
        kind=Asset.Kind.REPOSITORY if kind == "repository" else Asset.Kind.CONTAINER_IMAGE,
    )
    if kind == "repository":
        Repository.objects.create(asset=asset, owner="private-owner", repository_name="repo")
    else:
        ContainerImage.objects.create(asset=asset, image_reference="private-image:local")
    sent: list[int] = []
    task_name = "scan_repository_task" if kind == "repository" else "scan_container_image_task"
    monkeypatch.setattr(tasks, task_name, SimpleNamespace(delay=sent.append))
    return asset, actor, sent


@pytest.mark.parametrize("channel", ["API", "dashboard"])
@pytest.mark.parametrize("kind", ["repository", "image"])
@pytest.mark.parametrize("operation", ["enable", "disable"])
def test_schedule_change_records_redacted_audit(
    monkeypatch: pytest.MonkeyPatch, channel: str, kind: str, operation: str
) -> None:
    asset, actor, sent = schedule_audit_setup(monkeypatch, kind)
    if operation == "disable":
        scan = ScanRun.objects.create(asset=asset, scanner_name="private-scanner")
        ScanSchedule.objects.create(
            asset=asset, enabled=True, last_scan=scan, source_snapshot=source_snapshot(asset)
        )
    else:
        task_name = "scan_repository_task" if kind == "repository" else "scan_container_image_task"

        def send(scan_id: int) -> None:
            assert not connection.in_atomic_block
            schedule = ScanSchedule.objects.get(asset=asset)
            assert schedule.enabled and schedule.last_scan_id == scan_id
            event = LogEntry.objects.get()
            assert event.user_id == actor.pk and event.object_id == str(asset.pk)
            assert event.change_message == f"Enabled scan schedule via {channel}"
            sent.append(scan_id)

        monkeypatch.setattr(tasks, task_name, SimpleNamespace(delay=send))
    data = {"enabled": operation == "enable", "confirm": True}
    if operation == "enable":
        data["source_fingerprint"] = source_fingerprint(source_snapshot(asset))
    if channel == "API":
        api = APIClient()
        api.force_authenticate(actor)
        response = api.post(
            f"/api/assets/{asset.pk}/scan-schedule/?audit_channel=dashboard",
            data,
            format="json",
            HTTP_X_CICLOSEC_AUDIT_CHANNEL="dashboard",
        )
        assert response.status_code == (202 if operation == "enable" else 200)
    else:
        client = Client()
        client.force_login(actor)
        data["enabled"] = "true" if operation == "enable" else "false"
        data["confirm"] = "true"
        data["audit_channel"] = "API"
        assert client.post(f"/assets/{asset.pk}/schedule/", data).status_code == 302
    schedule = ScanSchedule.objects.get(asset=asset)
    assert schedule.enabled is (operation == "enable")
    event = LogEntry.objects.get()
    assert event.user_id == actor.pk
    assert event.content_type.model == "asset"
    assert event.object_id == str(asset.pk)
    assert event.action_flag == CHANGE
    assert (
        event.change_message
        == f"{'Enabled' if operation == 'enable' else 'Disabled'} scan schedule via {channel}"
    )
    assert "private" not in event.object_repr + event.change_message
    if operation == "enable":
        assert sent == [schedule.last_scan_id]
    else:
        scan.refresh_from_db()
        assert scan.status == ScanRun.Status.QUEUED
        assert sent == []


@pytest.mark.parametrize("channel", ["API", "dashboard"])
@pytest.mark.parametrize("error_type", [DatabaseError, IntegrityError])
@pytest.mark.parametrize("operation", ["enable", "disable"])
def test_schedule_audit_failure_rolls_back_without_dispatch(
    monkeypatch: pytest.MonkeyPatch, channel: str, error_type: type[DatabaseError], operation: str
) -> None:
    asset, actor, sent = schedule_audit_setup(monkeypatch)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.SUCCEEDED)
    ScanSchedule.objects.create(
        asset=asset,
        enabled=operation == "disable",
        last_scan=scan,
        activated_at=timezone.now(),
        paused_reason="scan_failed_or_partial",
        source_snapshot=source_snapshot(asset),
    )
    before_schedules = list(ScanSchedule.objects.values())
    before_scans = list(ScanRun.objects.values())

    def fail_audit(**_kwargs: object) -> None:
        raise error_type("audit unavailable")

    monkeypatch.setattr(LogEntry.objects, "create", fail_audit)
    data = {"enabled": operation == "enable", "confirm": True}
    if operation == "enable":
        data["source_fingerprint"] = source_fingerprint(source_snapshot(asset))
    with pytest.raises(error_type, match="audit unavailable"):
        if channel == "API":
            api = APIClient()
            api.force_authenticate(actor)
            api.post(f"/api/assets/{asset.pk}/scan-schedule/", data, format="json")
        else:
            client = Client()
            client.force_login(actor)
            data["enabled"] = "true" if operation == "enable" else "false"
            data["confirm"] = "true"
            client.post(f"/assets/{asset.pk}/schedule/", data)
    assert list(ScanSchedule.objects.values()) == before_schedules
    assert list(ScanRun.objects.values()) == before_scans
    assert not LogEntry.objects.exists()
    assert sent == []


@pytest.mark.parametrize("channel", ["API", "dashboard"])
@pytest.mark.parametrize("existing", [False, True])
def test_disabling_an_already_disabled_schedule_creates_no_audit(
    monkeypatch: pytest.MonkeyPatch, channel: str, existing: bool
) -> None:
    asset, actor, sent = schedule_audit_setup(monkeypatch)
    if existing:
        ScanSchedule.objects.create(asset=asset, enabled=False)
    if channel == "API":
        client = APIClient()
        client.force_authenticate(actor)
        response = client.post(
            f"/api/assets/{asset.pk}/scan-schedule/", {"enabled": False}, format="json"
        )
        assert response.status_code == 200
    else:
        client = Client()
        client.force_login(actor)
        assert client.post(f"/assets/{asset.pk}/schedule/", {"enabled": "false"}).status_code == 302
    assert not LogEntry.objects.exists()
    assert ScanSchedule.objects.filter(asset=asset).exists() is existing
    assert not ScanRun.objects.exists()
    assert sent == []


@pytest.mark.parametrize("channel", ["API", "dashboard"])
def test_schedule_audit_survives_uncertain_delivery(
    monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    asset, actor, _sent = schedule_audit_setup(monkeypatch)

    def fail_send(_scan_id: int) -> None:
        assert not connection.in_atomic_block
        assert LogEntry.objects.get().user_id == actor.pk
        raise OSError("private broker details")

    monkeypatch.setattr(tasks, "scan_repository_task", SimpleNamespace(delay=fail_send))
    fingerprint = source_fingerprint(source_snapshot(asset))
    if channel == "API":
        client = APIClient()
        client.force_authenticate(actor)
        response = client.post(
            f"/api/assets/{asset.pk}/scan-schedule/",
            {"enabled": True, "confirm": True, "source_fingerprint": fingerprint},
            format="json",
        )
        assert response.status_code == 503
    else:
        client = Client()
        client.force_login(actor)
        response = client.post(
            f"/assets/{asset.pk}/schedule/",
            {"enabled": "true", "confirm": "true", "source_fingerprint": fingerprint},
        )
        assert response.status_code == 302
    schedule = ScanSchedule.objects.get(asset=asset)
    assert schedule.enabled
    assert schedule.last_scan.metadata["dispatch_uncertain"] is True
    event = LogEntry.objects.get()
    assert event.change_message == f"Enabled scan schedule via {channel}"
    assert "private" not in event.object_repr + event.change_message


@pytest.mark.parametrize("commit", [True, False])
def test_schedule_change_and_audit_follow_outer_transaction(
    monkeypatch: pytest.MonkeyPatch, commit: bool
) -> None:
    asset, actor, sent = schedule_audit_setup(monkeypatch)
    api = APIClient()
    api.force_authenticate(actor)
    fingerprint = source_fingerprint(source_snapshot(asset))
    with transaction.atomic():
        response = api.post(
            f"/api/assets/{asset.pk}/scan-schedule/",
            {"enabled": True, "confirm": True, "source_fingerprint": fingerprint},
            format="json",
        )
        assert response.status_code == 202
        scan_id = response.data["scan_id"]
        assert ScanSchedule.objects.get(asset=asset).enabled
        assert LogEntry.objects.filter(user=actor, object_id=str(asset.pk)).exists()
        assert sent == []
        if not commit:
            transaction.set_rollback(True)
    assert ScanSchedule.objects.filter(asset=asset).exists() is commit
    assert ScanRun.objects.filter(pk=scan_id).exists() is commit
    assert LogEntry.objects.filter(user=actor, object_id=str(asset.pk)).exists() is commit
    assert sent == ([scan_id] if commit else [])


def test_reauthorizing_a_paused_schedule_creates_an_audit_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asset, actor, sent = schedule_audit_setup(monkeypatch)
    prior = ScanRun.objects.create(
        asset=asset, scanner_name="test", status=ScanRun.Status.FAILED, finished_at=timezone.now()
    )
    schedule = ScanSchedule.objects.create(
        asset=asset,
        enabled=True,
        last_scan=prior,
        activated_at=timezone.now(),
        paused_reason="scan_failed_or_partial",
        source_snapshot=source_snapshot(asset),
    )
    api = APIClient()
    api.force_authenticate(actor)
    response = enable(api, asset)
    assert response.status_code == 202
    schedule.refresh_from_db()
    assert schedule.enabled and schedule.paused_reason == ""
    assert sent == [response.data["scan_id"]]
    event = LogEntry.objects.get()
    assert event.change_message == "Enabled scan schedule via API"
    assert event.object_id == str(asset.pk)
    assert enable(api, asset).status_code == 409
    assert LogEntry.objects.count() == 1


def test_concurrent_schedule_authorizations_create_one_audit_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent schedule authorization requires PostgreSQL")
    asset, first_actor, sent = schedule_audit_setup(monkeypatch)
    second_actor = get_user_model().objects.create_user(username="other-operator", is_staff=True)
    fingerprint = source_fingerprint(source_snapshot(asset))
    barrier = threading.Barrier(2)

    def authorize(actor) -> tuple[int, int]:
        close_old_connections()
        try:
            api = APIClient()
            api.force_authenticate(actor)
            barrier.wait(timeout=10)
            response = api.post(
                f"/api/assets/{asset.pk}/scan-schedule/",
                {"enabled": True, "confirm": True, "source_fingerprint": fingerprint},
                format="json",
            )
            return actor.pk, response.status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(authorize, [first_actor, second_actor]))
    assert sorted(status for _, status in results) == [202, 409]
    schedule = ScanSchedule.objects.get(asset=asset)
    event = LogEntry.objects.get()
    assert schedule.enabled
    assert sent == [schedule.last_scan_id]
    assert event.user_id == next(actor_id for actor_id, status in results if status == 202)
    assert event.object_id == str(asset.pk)


def test_schedule_audit_admin_shows_actions_without_source_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asset, actor, sent = schedule_audit_setup(monkeypatch)
    administrator = get_user_model().objects.create_superuser(
        username="audit-admin", password="test-password"
    )
    api = APIClient()
    api.force_authenticate(actor)
    assert enable(api, asset).status_code == 202
    assert (
        api.post(
            f"/api/assets/{asset.pk}/scan-schedule/", {"enabled": False}, format="json"
        ).status_code
        == 200
    )
    repository = Repository.objects.get(asset=asset)
    unrelated = LogEntry.objects.create(
        user=actor,
        content_type=ContentType.objects.get_for_model(repository),
        object_id=str(repository.pk),
        object_repr="private-invalid-event",
        action_flag=CHANGE,
        change_message="Enabled scan schedule via API",
    )
    mismatched = LogEntry.objects.create(
        user=actor,
        content_type=ContentType.objects.get_for_model(asset),
        object_id=str(asset.pk),
        object_repr="private-invalid-action",
        action_flag=ADDITION,
        change_message="Enabled scan schedule via API",
    )
    client = Client()
    client.force_login(administrator)
    response = client.get("/admin/admin/logentry/")
    assert response.status_code == 200
    events = list(response.context["cl"].result_list)
    assert len(events) == 2 and unrelated not in events and mismatched not in events
    assert {event.object_id for event in events} == {str(asset.pk)}
    html = response.content.decode()
    assert "Programación habilitada" in html and "Programación deshabilitada" in html
    assert "schedule-operator" in html and "API" in html
    assert "private" not in html
    assert len(sent) == 1


def test_concurrent_scan_cancellations_create_one_audit_event() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent cancellation requires PostgreSQL")
    users = [
        get_user_model().objects.create_user(username=f"cancel-operator-{i}", is_staff=True)
        for i in range(2)
    ]
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    barrier = threading.Barrier(2)

    def cancel(actor) -> tuple[int, int]:
        close_old_connections()
        try:
            client = APIClient()
            client.force_authenticate(actor)
            barrier.wait(timeout=10)
            response = client.post(
                f"/api/scans/{scan.pk}/cancel-queued/", {"confirm": True}, format="json"
            )
            return actor.pk, response.status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(cancel, users))
    assert sorted(status for _, status in results) == [200, 409]
    event = LogEntry.objects.get()
    assert event.user_id == next(actor_id for actor_id, status in results if status == 200)
    assert event.object_id == str(scan.pk)
    scan.refresh_from_db()
    assert scan.status == ScanRun.Status.CANCELLED
    assert scan.metadata["cancelled_by_user_id"] == event.user_id


@pytest.mark.parametrize("channel", ["API", "dashboard", "dashboard_live"])
@pytest.mark.parametrize("kind", ["repository", "image"])
@pytest.mark.parametrize("delivery", ["confirmed", "uncertain"])
def test_manual_scan_request_audit_precedes_dispatch(
    monkeypatch: pytest.MonkeyPatch, channel: str, kind: str, delivery: str
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    config.docker.enabled = True
    config.docker.allow_local_daemon = True
    config.docker.images = [DockerImageConfig(reference="private-image:local")]
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="scan-requester", is_staff=True)
    asset = Asset.objects.create(
        name="private-asset",
        kind=Asset.Kind.REPOSITORY if kind == "repository" else Asset.Kind.CONTAINER_IMAGE,
    )
    if kind == "repository":
        Repository.objects.create(asset=asset, owner="private-owner", repository_name="repo")
    else:
        ContainerImage.objects.create(asset=asset, image_reference="private-image:local")
    sent = []

    def send(scan_id: int) -> None:
        assert not connection.in_atomic_block
        event = LogEntry.objects.get()
        assert event.user_id == actor.pk
        assert event.object_id == str(scan_id)
        assert event.action_flag == ADDITION
        assert (
            event.change_message
            == f"Requested scan via {'API' if channel == 'API' else 'dashboard'}"
        )
        assert "private" not in event.object_repr + event.change_message
        sent.append(scan_id)
        if delivery == "uncertain":
            raise OSError("private broker details")

    task_name = "scan_repository_task" if kind == "repository" else "scan_container_image_task"
    monkeypatch.setattr(scan_views, task_name, SimpleNamespace(delay=send))
    if channel == "API":
        api = APIClient()
        api.force_authenticate(actor)
        response = api.post(
            "/api/scans/?audit_channel=dashboard",
            {"asset": asset.pk},
            format="json",
            HTTP_X_CICLOSEC_AUDIT_CHANNEL="dashboard",
        )
        assert response.status_code == (202 if delivery == "confirmed" else 503)
    else:
        client = Client()
        client.force_login(actor)
        headers = {"HTTP_X_CICLOSEC_LIVE": "dashboard"} if channel == "dashboard_live" else {}
        response = client.post(
            f"/assets/{asset.pk}/scan/",
            {"asset": asset.pk, "audit_channel": "API"},
            **headers,
        )
        expected = 202 if delivery == "confirmed" else 503
        assert response.status_code == (expected if channel == "dashboard_live" else 302)
    scan = ScanRun.objects.get(asset=asset)
    assert sent == [scan.pk]
    assert scan.status == ScanRun.Status.QUEUED
    assert scan.metadata.get("dispatch_uncertain") is (True if delivery == "uncertain" else None)
    assert LogEntry.objects.get().object_id == str(scan.pk)


@pytest.mark.parametrize("channel", ["API", "dashboard"])
@pytest.mark.parametrize("error_type", [DatabaseError, IntegrityError])
def test_manual_scan_request_audit_failure_prevents_reservation_and_dispatch(
    monkeypatch: pytest.MonkeyPatch, channel: str, error_type: type[DatabaseError]
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="scan-requester", is_staff=True)
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))

    def fail_audit(**_kwargs: object) -> None:
        raise error_type("audit unavailable")

    monkeypatch.setattr(LogEntry.objects, "create", fail_audit)
    with pytest.raises(error_type, match="audit unavailable"):
        if channel == "API":
            api = APIClient()
            api.force_authenticate(actor)
            api.post("/api/scans/", {"asset": asset.pk}, format="json")
        else:
            client = Client()
            client.force_login(actor)
            client.post(f"/assets/{asset.pk}/scan/", {"asset": asset.pk})
    assert not ScanRun.objects.exists()
    assert not LogEntry.objects.exists()
    assert sent == []


@pytest.mark.parametrize("commit", [True, False])
def test_manual_scan_request_and_audit_follow_outer_transaction(
    monkeypatch: pytest.MonkeyPatch, commit: bool
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="scan-requester", is_staff=True)
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))
    client = APIClient()
    client.force_authenticate(actor)
    with transaction.atomic():
        response = client.post("/api/scans/", {"asset": asset.pk}, format="json")
        assert response.status_code == 202
        scan_id = response.data["id"]
        assert ScanRun.objects.filter(pk=scan_id).exists()
        assert LogEntry.objects.filter(user=actor, object_id=str(scan_id)).exists()
        assert sent == []
        if not commit:
            transaction.set_rollback(True)
    assert ScanRun.objects.filter(pk=scan_id).exists() is commit
    assert LogEntry.objects.filter(user=actor, object_id=str(scan_id)).exists() is commit
    assert sent == ([scan_id] if commit else [])


def test_concurrent_manual_scan_requests_create_one_audit_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    if connection.vendor != "postgresql":
        pytest.skip("Concurrent scan requests require PostgreSQL")
    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actors = [
        get_user_model().objects.create_user(username=f"request-operator-{i}", is_staff=True)
        for i in range(2)
    ]
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))
    barrier = threading.Barrier(2)

    def request(actor) -> tuple[int, int]:
        close_old_connections()
        try:
            client = APIClient()
            client.force_authenticate(actor)
            barrier.wait(timeout=10)
            response = client.post("/api/scans/", {"asset": asset.pk}, format="json")
            return actor.pk, response.status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(request, actors))
    assert sorted(status for _, status in results) == [202, 409]
    scan = ScanRun.objects.get(asset=asset)
    event = LogEntry.objects.get()
    assert event.user_id == next(actor_id for actor_id, status in results if status == 202)
    assert event.object_id == str(scan.pk)
    assert sent == [scan.pk]


@pytest.mark.parametrize("channel", ["API", "dashboard", "dashboard_live"])
def test_scan_request_handles_asset_removed_after_validation(
    monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="deleted-asset-operator", is_staff=True)
    asset = Asset.objects.create(name="temporary", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))
    lock_operator = scan_views.lock_project_operator

    def remove_asset_after_validation(user: object, asset_id: int) -> None:
        lock_operator(user, asset_id)
        Asset.objects.filter(pk=asset.pk).delete()

    monkeypatch.setattr(scan_views, "lock_project_operator", remove_asset_after_validation)
    if channel == "API":
        client = APIClient()
        client.force_authenticate(actor)
        response = client.post("/api/scans/", {"asset": asset.pk}, format="json")
    else:
        client = Client()
        client.force_login(actor)
        headers = {"HTTP_X_CICLOSEC_LIVE": "dashboard"} if channel == "dashboard_live" else {}
        response = client.post(f"/assets/{asset.pk}/scan/", {"asset": asset.pk}, **headers)

    assert response.status_code == 404
    if channel == "dashboard_live":
        assert response.json()["detail"] == "El activo ya no existe."
    assert not ScanRun.objects.exists()
    assert not LogEntry.objects.exists()
    assert sent == []


@pytest.mark.parametrize("channel", ["API", "dashboard"])
def test_scan_request_requires_session_csrf(
    monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="csrf-scan-operator", is_staff=True)
    asset = Asset.objects.create(name="csrf-fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))
    client = APIClient(enforce_csrf_checks=True) if channel == "API" else Client(
        enforce_csrf_checks=True
    )
    client.force_login(actor)
    path = "/api/scans/" if channel == "API" else f"/assets/{asset.pk}/scan/"
    assert client.post(path, {"asset": asset.pk}).status_code == 403
    assert not ScanRun.objects.exists()
    assert not LogEntry.objects.exists()
    assert sent == []

    client.get(f"/assets/{asset.pk}/")
    token = client.cookies["csrftoken"].value
    response = client.post(path, {"asset": asset.pk}, HTTP_X_CSRFTOKEN=token)
    assert response.status_code == (202 if channel == "API" else 302)
    scan = ScanRun.objects.get(asset=asset)
    assert sent == [scan.pk]
    assert LogEntry.objects.get().user_id == actor.pk


@pytest.mark.parametrize("channel", ["API", "dashboard"])
def test_requested_scan_failure_is_visible_on_both_channels(
    monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="scan-observer", is_staff=True)
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))
    api = APIClient()
    api.force_authenticate(actor)
    dashboard = Client()
    dashboard.force_login(actor)
    if channel == "API":
        response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
        assert response.status_code == 202
    else:
        response = dashboard.post(
            f"/assets/{asset.pk}/scan/",
            {"asset": asset.pk},
            HTTP_X_CICLOSEC_LIVE="dashboard",
        )
        assert response.status_code == 202
    scan = ScanRun.objects.get(asset=asset)
    assert sent == [scan.pk]
    assert api.get(f"/api/scans/{scan.pk}/").data["status"] == ScanRun.Status.QUEUED

    Asset.objects.filter(pk=asset.pk).update(enabled=False)

    def unexpected_access(*_args: object, **_kwargs: object) -> None:
        pytest.fail("A disabled asset must not access its source")

    monkeypatch.setattr(services, "checkout_github_repository", unexpected_access)
    services.scan_registered_repository(scan.pk)
    result = api.get(f"/api/scans/{scan.pk}/")
    assert result.data["status"] == ScanRun.Status.FAILED
    assert result.data["metadata"]["diagnostic_codes"] == ["asset_disabled"]
    detail = dashboard.get(f"/history/{scan.pk}/")
    assert "El activo estaba deshabilitado" in detail.content.decode()
    assert "La ejecución no tiene cobertura completa" in detail.content.decode()


def test_concurrent_dashboard_and_api_share_queue_capacity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views
    from ciclosec.scans.models import ScanConcurrencyGate

    if connection.vendor != "postgresql":
        pytest.skip("Concurrent scan admission requires PostgreSQL")
    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    config.scanning.execution.max_queued_scans = 1
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actors = [
        get_user_model().objects.create_user(username=f"capacity-operator-{i}", is_staff=True)
        for i in range(2)
    ]
    assets = [
        Asset.objects.create(name=f"capacity-asset-{i}", kind=Asset.Kind.REPOSITORY)
        for i in range(2)
    ]
    for i, asset in enumerate(assets):
        Repository.objects.create(asset=asset, owner="example", repository_name=f"repo-{i}")
    sent: list[int] = []
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=sent.append))
    barrier = threading.Barrier(2)
    worker_pids: list[int] = []
    ScanConcurrencyGate.objects.get_or_create(pk=1)

    def request(index: int) -> int:
        close_old_connections()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_backend_pid()")
                worker_pids.append(cursor.fetchone()[0])
            if index == 0:
                client = APIClient()
                client.force_authenticate(actors[index])
                barrier.wait(timeout=10)
                return client.post("/api/scans/", {"asset": assets[index].pk}).status_code
            client = Client()
            client.force_login(actors[index])
            barrier.wait(timeout=10)
            return client.post(
                f"/assets/{assets[index].pk}/scan/",
                {"asset": assets[index].pk},
                HTTP_X_CICLOSEC_LIVE="dashboard",
            ).status_code
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as executor:
        with transaction.atomic():
            ScanConcurrencyGate.objects.select_for_update().get(pk=1)
            futures = [executor.submit(request, index) for index in range(2)]
            deadline = time.monotonic() + 10
            blocked = 0
            while time.monotonic() < deadline:
                if len(worker_pids) == 2:
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT pg_stat_clear_snapshot()")
                        cursor.execute(
                            "SELECT count(*) FROM pg_stat_activity "
                            "WHERE pid IN (%s, %s) AND wait_event_type = 'Lock'",
                            worker_pids,
                        )
                        blocked = cursor.fetchone()[0]
                    if blocked == 2:
                        break
                time.sleep(0.02)
            assert blocked == 2
        statuses = [future.result(timeout=10) for future in futures]
    assert sorted(statuses) == [202, 429]
    assert ScanRun.objects.filter(status=ScanRun.Status.QUEUED).count() == 1
    assert len(sent) == 1
    assert LogEntry.objects.count() == 1


def test_manual_scan_request_is_visible_in_admin_without_source_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="scan-requester", is_staff=True)
    administrator = get_user_model().objects.create_superuser(
        username="audit-admin", password="test-password"
    )
    asset = Asset.objects.create(name="private-asset", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="private-owner", repository_name="repo")
    monkeypatch.setattr(scan_views, "scan_repository_task", SimpleNamespace(delay=lambda _: None))
    api = APIClient()
    api.force_authenticate(actor)
    response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
    assert response.status_code == 202
    scan_id = response.data["id"]
    assert (
        api.post(
            f"/api/scans/{scan_id}/cancel-queued/", {"confirm": True}, format="json"
        ).status_code
        == 200
    )
    unexpected = LogEntry.objects.create(
        user=actor,
        content_type=ContentType.objects.get_for_model(ScanRun),
        object_id="99",
        object_repr="private-invalid-event",
        action_flag=CHANGE,
        change_message="Requested scan via API",
    )
    client = Client()
    client.force_login(administrator)
    listing = client.get("/admin/admin/logentry/")
    assert listing.status_code == 200
    events = list(listing.context["cl"].result_list)
    assert len(events) == 2 and unexpected not in events
    assert {event.object_id for event in events} == {str(scan_id)}
    html = listing.content.decode()
    assert "Solicitud manual" in html and "Cancelación en cola" in html
    assert "scan-requester" in html and "API" in html
    assert "private" not in html


def test_schedule_reservation_is_not_attributed_as_a_manual_request(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    assert response.status_code == 202
    assert sent == [response.data["scan_id"]]
    assert not LogEntry.objects.filter(content_type__model="scanrun").exists()


@pytest.mark.parametrize("operation", ["request", "enable", "disable", "cancel"])
@pytest.mark.parametrize("revoked_field", ["is_staff", "is_active"])
def test_scan_actions_reject_stale_actor(
    monkeypatch: pytest.MonkeyPatch, operation: str, revoked_field: str
) -> None:
    from django.conf import settings

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_repository_task, "delay", sent.append)
    actor = get_user_model().objects.create_user(username="stale-operator", is_staff=True)
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    client = APIClient()
    client.force_authenticate(actor)
    if operation == "request":
        path, data = "/api/scans/", {"asset": asset.pk}
    elif operation == "cancel":
        scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
        path, data = f"/api/scans/{scan.pk}/cancel-queued/", {"confirm": True}
    else:
        path = f"/api/assets/{asset.pk}/scan-schedule/"
        if operation == "disable":
            ScanSchedule.objects.create(asset=asset, enabled=True)
            data = {"enabled": False}
        else:
            data = {
                "enabled": True,
                "confirm": True,
                "source_fingerprint": source_fingerprint(source_snapshot(asset)),
            }
    get_user_model().objects.filter(pk=actor.pk).update(**{revoked_field: False})
    response = client.post(path, data, format="json")
    assert response.status_code == 403
    assert response.data["code"] == "operator_permission_revoked"
    assert not sent
    assert not LogEntry.objects.exists()
    if operation == "cancel":
        scan.refresh_from_db()
        assert scan.status == ScanRun.Status.QUEUED
        assert not LogEntry.objects.exists()
    else:
        assert not ScanRun.objects.filter(asset=asset).exists()
        if operation == "request":
            assert not LogEntry.objects.exists()
    if operation == "disable":
        assert ScanSchedule.objects.get(asset=asset).enabled
    else:
        assert not ScanSchedule.objects.filter(asset=asset).exists()


@pytest.mark.parametrize("operation", ["request", "enable", "disable", "cancel"])
@pytest.mark.parametrize("channel", ["api", "web"])
def test_scan_actions_block_on_concurrent_revocation(
    monkeypatch: pytest.MonkeyPatch, operation: str, channel: str
) -> None:
    from django.conf import settings

    if connection.vendor != "postgresql":
        pytest.skip("Concurrent role revocation requires PostgreSQL")
    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_repository_task, "delay", sent.append)
    actor = get_user_model().objects.create_user(username="revoked-operator", is_staff=True)
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    client = Client()
    client.force_login(actor)
    if operation == "request":
        path = "/api/scans/" if channel == "api" else f"/assets/{asset.pk}/scan/"
        data = {"asset": asset.pk}
    elif operation == "cancel":
        scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
        path = (
            f"/api/scans/{scan.pk}/cancel-queued/"
            if channel == "api"
            else f"/history/{scan.pk}/cancel/"
        )
        data = {"confirm": "true"}
    else:
        path = (
            f"/api/assets/{asset.pk}/scan-schedule/"
            if channel == "api"
            else f"/assets/{asset.pk}/schedule/"
        )
        if operation == "disable":
            ScanSchedule.objects.create(asset=asset, enabled=True)
            data = {"enabled": "false"}
        else:
            data = {
                "enabled": "true",
                "confirm": "true",
                "source_fingerprint": source_fingerprint(source_snapshot(asset)),
            }
    locked, attempted, release = threading.Event(), threading.Event(), threading.Event()

    def revoke() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                user = get_user_model().objects.select_for_update().get(pk=actor.pk)
                user.is_staff = False
                user.save(update_fields=["is_staff"])
                locked.set()
                if not release.wait(15):
                    raise TimeoutError("Scan action did not reach authorization lock")
        finally:
            connections.close_all()

    def submit() -> int:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and "auth_user" in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                return client.post(path, data).status_code
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as executor:
        revocation = executor.submit(revoke)
        try:
            assert locked.wait(15)
            action = executor.submit(submit)
            assert attempted.wait(15)
            assert not action.done()
        finally:
            release.set()
        revocation.result(timeout=15)
        assert action.result(timeout=15) == 403
    assert not sent
    assert not LogEntry.objects.exists()
    if operation == "cancel":
        scan.refresh_from_db()
        assert scan.status == ScanRun.Status.QUEUED
    else:
        assert not ScanRun.objects.filter(asset=asset).exists()
    if operation == "disable":
        assert ScanSchedule.objects.get(asset=asset).enabled
    else:
        assert not ScanSchedule.objects.filter(asset=asset).exists()


@pytest.mark.parametrize("operation", ["request", "enable"])
def test_revocation_after_scan_commit_does_not_cancel_dispatch(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    from django.conf import settings

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="committed-operator", is_staff=True)
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    client = APIClient()
    client.force_authenticate(actor)
    sent: list[int] = []

    def revoke_and_send(scan_id: int) -> None:
        assert not connection.in_atomic_block
        get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)
        sent.append(scan_id)

    monkeypatch.setattr(tasks.scan_repository_task, "delay", revoke_and_send)
    if operation == "request":
        path, data = "/api/scans/", {"asset": asset.pk}
    else:
        path = f"/api/assets/{asset.pk}/scan-schedule/"
        data = {
            "enabled": True,
            "confirm": True,
            "source_fingerprint": source_fingerprint(source_snapshot(asset)),
        }
    response = client.post(path, data, format="json")
    assert response.status_code == 202
    assert sent == [ScanRun.objects.get(asset=asset).pk]
    actor.refresh_from_db()
    assert not actor.is_staff
    if operation == "enable":
        assert ScanSchedule.objects.get(asset=asset).enabled


def test_live_scan_revocation_returns_forbidden_not_configuration_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.conf import settings

    from ciclosec.scans.api import views as scan_views

    config = CicloSecConfig()
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="live-operator", is_staff=True)
    asset = Asset.objects.create(name="synthetic", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    client = Client()
    client.force_login(actor)
    original = scan_views.lock_project_operator

    def revoke_before_lock(user: object, asset_id: int) -> None:
        get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)
        original(user, asset_id)

    monkeypatch.setattr(scan_views, "lock_project_operator", revoke_before_lock)
    response = client.post(
        f"/assets/{asset.pk}/scan/", {"asset": asset.pk}, HTTP_X_CICLOSEC_LIVE="dashboard"
    )
    assert response.status_code == 403
    assert "permisos de operador" in response.json()["detail"]
    assert not ScanRun.objects.filter(asset=asset).exists()


def test_enable_requires_staff_confirmation_and_available_capacity(
    scheduling_case: tuple[Asset, APIClient, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from django.conf import settings

    asset, client, sent = scheduling_case
    url = f"/api/assets/{asset.pk}/scan-schedule/"
    user = get_user_model().objects.create_user(username="ordinary")
    client.force_authenticate(user=user)
    assert enable(client, asset).status_code == 403
    client.force_authenticate(user=None)
    assert client.post(url, {"enabled": True, "confirm": True}, format="json").status_code in (
        401,
        403,
    )
    admin = get_user_model().objects.get(username="admin")
    client.force_authenticate(user=admin)
    assert client.post(url, {"enabled": True}, format="json").status_code == 400
    active = ScanRun.objects.create(asset=asset, scanner_name="test")
    assert enable(client, asset).status_code == 409
    assert not ScanSchedule.objects.exists()
    active.status = ScanRun.Status.CANCELLED
    active.finished_at = timezone.now()
    active.save(update_fields=["status", "finished_at"])
    settings.CICLOSEC_CONFIG.scanning.execution.max_queued_scans = 1
    other = Asset.objects.create(name="busy", kind=Asset.Kind.REPOSITORY)
    queued = ScanRun.objects.create(asset=other, scanner_name="test")
    assert enable(client, asset).status_code == 429
    assert not ScanSchedule.objects.exists()
    assert sent == []
    assert not LogEntry.objects.exists()
    queued.status = ScanRun.Status.CANCELLED
    queued.finished_at = timezone.now()
    queued.save(update_fields=["status", "finished_at"])
    response = enable(client, asset)
    assert response.status_code == 202
    assert sent == [response.data["scan_id"]]
    assert client.get(url).data["status"] == "enabled"
    assert enable(client, asset).status_code == 409


def test_interval_starts_at_completion_and_catches_up_only_once(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    scan.status = ScanRun.Status.SUCCEEDED
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "finished_at"])
    process_schedule(asset.pk)
    assert len(sent) == 1
    schedule = ScanSchedule.objects.get(asset=asset)
    schedule.activated_at = timezone.now() - timedelta(days=10)
    schedule.save(update_fields=["activated_at"])
    scan.finished_at = timezone.now() - timedelta(days=5)
    scan.save(update_fields=["finished_at"])
    process_schedule(asset.pk)
    process_schedule(asset.pk)
    assert len(sent) == 2
    assert ScanRun.objects.filter(asset=asset, status=ScanRun.Status.QUEUED).count() == 1
    assert ScanSchedule.objects.get(asset=asset).last_scan_id == sent[-1]


def test_checkov_scope_only_partial_continues_schedule(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    scan.status = ScanRun.Status.PARTIAL
    scan.finished_at = timezone.now() - timedelta(days=2)
    scan.warnings = [
        "Checkov scanned only the local snapshot; external module coverage is not verified."
    ]
    scan.metadata = {
        **scan.metadata,
        "diagnostic_codes": ["checkov_partial_scope"],
        "source_results": {
            "sbom": {"status": "available"},
            "osv_scanner": {"status": "available"},
            "trivy": {"status": "available"},
            "github_dependabot": {"status": "available"},
            "checkov": {"status": "available", "scope": "local_snapshot"},
        },
        "scanner_executions": {
            "osv_scanner": {"status": "available"},
            "trivy": {"status": "available"},
            "checkov": {"status": "available", "diagnostic": None, "scope": "local_snapshot"},
        },
    }
    scan.save(update_fields=["status", "finished_at", "warnings", "metadata"])
    schedule = ScanSchedule.objects.get(asset=asset)
    schedule.activated_at = timezone.now() - timedelta(days=3)
    schedule.save(update_fields=["activated_at"])
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "enabled"
    process_schedule(asset.pk)
    assert len(sent) == 2


@pytest.mark.parametrize("extra_problem", ["warning", "diagnostic", "unavailable"])
def test_checkov_scope_with_other_problem_still_pauses(
    scheduling_case: tuple[Asset, APIClient, list[int]], extra_problem: str
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    scan.status = ScanRun.Status.PARTIAL
    scan.finished_at = timezone.now()
    scan.warnings = [
        "Checkov scanned only the local snapshot; external module coverage is not verified."
    ]
    scan.metadata = {
        **scan.metadata,
        "diagnostic_codes": ["checkov_partial_scope"],
        "source_results": {
            "sbom": {"status": "available"},
            "osv_scanner": {"status": "available"},
            "trivy": {"status": "available"},
            "github_dependabot": {"status": "available"},
            "checkov": {"status": "available", "scope": "local_snapshot"},
        },
        "scanner_executions": {
            "osv_scanner": {"status": "available"},
            "trivy": {"status": "available"},
            "checkov": {"status": "available", "diagnostic": None, "scope": "local_snapshot"},
        },
    }
    if extra_problem == "warning":
        scan.warnings.append("Another scanner failed.")
    elif extra_problem == "diagnostic":
        scan.metadata["diagnostic_codes"].append("trivy_unavailable")
    else:
        scan.metadata["source_results"]["trivy"]["status"] = "unavailable"
    scan.save(update_fields=["status", "finished_at", "warnings", "metadata"])
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "paused"
    process_schedule(asset.pk)
    assert len(sent) == 1


@pytest.mark.parametrize("status", [ScanRun.Status.FAILED, ScanRun.Status.PARTIAL])
def test_failures_pause_and_admin_can_explicitly_resume(
    scheduling_case: tuple[Asset, APIClient, list[int]], status: str
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    scan.status = status
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "finished_at"])
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "paused"
    process_schedule(asset.pk)
    assert ScanSchedule.objects.get(asset=asset).paused_reason == "scan_failed_or_partial"
    assert len(sent) == 1
    resumed = enable(client, asset)
    assert resumed.status_code == 202
    assert len(sent) == 2


def test_source_change_blocks_queued_scan_and_requires_reauthorization(
    scheduling_case: tuple[Asset, APIClient, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    repository = Repository.objects.get(asset=asset)
    repository.owner = "changed"
    repository.save(update_fields=["owner"])
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "paused"
    assert enable(client, asset).status_code == 409
    monkeypatch.setattr(
        services, "checkout_github_repository", lambda *_args, **_kwargs: pytest.fail("checkout")
    )
    scan = services.scan_registered_repository(response.data["scan_id"])
    assert scan.status == ScanRun.Status.FAILED
    assert "scheduled_source_changed" in scan.metadata["diagnostic_codes"]
    process_schedule(asset.pk)
    assert ScanSchedule.objects.get(asset=asset).paused_reason
    assert len(sent) == 1
    assert enable(client, asset).status_code == 202
    assert len(sent) == 2


def test_missing_scanner_network_authorization_fails_and_pauses_scheduled_scan(
    scheduling_case: tuple[Asset, APIClient, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from django.conf import settings

    asset, client, sent = scheduling_case
    settings.CICLOSEC_CONFIG.scanning.execution.allow_repository_scanners_with_network = True
    response = enable(client, asset)
    assert response.status_code == 202
    settings.CICLOSEC_CONFIG.scanning.execution.allow_repository_scanners_with_network = False
    monkeypatch.setattr(
        services, "checkout_github_repository", lambda *_args, **_kwargs: pytest.fail("checkout")
    )

    scan = services.scan_registered_repository(response.data["scan_id"])
    assert scan.status == ScanRun.Status.FAILED
    assert scan.metadata["diagnostic_codes"] == ["repository_scanner_network_not_authorized"]
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "paused"
    process_schedule(asset.pk)
    assert ScanSchedule.objects.get(asset=asset).paused_reason == "scan_failed_or_partial"
    assert sent == [scan.pk]


def test_reverting_repository_changes_still_requires_authorization(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, client, _sent = scheduling_case
    response = enable(client, asset)
    repository = Repository.objects.get(asset=asset)
    url = f"/api/repositories/{repository.pk}/"
    assert client.patch(url, {"owner": "changed"}, format="json").status_code == 200
    assert client.patch(url, {"owner": "example"}, format="json").status_code == 200
    repository.refresh_from_db()
    assert repository.source_revision == 2
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "paused"
    scan = services.scan_registered_repository(response.data["scan_id"])
    assert scan.status == ScanRun.Status.FAILED
    assert "scheduled_source_changed" in scan.metadata["diagnostic_codes"]


def test_authorization_rejects_source_changed_since_review(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, client, sent = scheduling_case
    url = f"/api/assets/{asset.pk}/scan-schedule/"
    fingerprint = client.get(url).data["source_fingerprint"]
    repository = Repository.objects.get(asset=asset)
    assert (
        client.patch(
            f"/api/repositories/{repository.pk}/", {"owner": "changed"}, format="json"
        ).status_code
        == 200
    )
    response = client.post(
        url,
        {"enabled": True, "confirm": True, "source_fingerprint": fingerprint},
        format="json",
    )
    assert response.status_code == 409
    assert not ScanSchedule.objects.exists()
    assert not ScanRun.objects.exists()
    assert sent == []


def test_manual_failure_pauses_enabled_schedule(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    first = ScanRun.objects.get(pk=response.data["scan_id"])
    first.status = ScanRun.Status.SUCCEEDED
    first.finished_at = timezone.now()
    first.save(update_fields=["status", "finished_at"])
    ScanRun.objects.create(
        asset=asset, scanner_name="manual", status=ScanRun.Status.FAILED, finished_at=timezone.now()
    )
    process_schedule(asset.pk)
    assert ScanSchedule.objects.get(asset=asset).paused_reason == "scan_failed_or_partial"
    assert len(sent) == 1


def test_uncertain_initial_delivery_does_not_repeat(
    scheduling_case: tuple[Asset, APIClient, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from kombu.exceptions import OperationalError

    asset, client, _sent = scheduling_case

    def fail(_scan_id: int) -> None:
        raise OperationalError("private broker details")

    monkeypatch.setattr(tasks.scan_repository_task, "delay", fail)
    response = enable(client, asset)
    assert response.status_code == 503
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    assert scan.metadata["dispatch_uncertain"] is True
    assert "private broker details" not in str(response.data)
    process_schedule(asset.pk)
    assert ScanRun.objects.filter(asset=asset).count() == 1


def test_scheduled_initial_dispatch_stays_pending_until_outer_commit(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    from django.db import transaction

    asset, client, sent = scheduling_case
    with transaction.atomic():
        response = enable(client, asset)
        assert response.status_code == 202
        scan = ScanRun.objects.get(pk=response.data["scan_id"])
        assert scan.metadata["initial_dispatch_pending"] is True
        assert scan.metadata["scheduled_source"]["owner"] == "example"
        assert sent == []
    scan.refresh_from_db()
    assert "initial_dispatch_pending" not in scan.metadata
    assert scan.metadata["scheduled_source"]["owner"] == "example"
    assert sent == [scan.pk]


def test_changed_image_source_is_not_scanned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.conf import settings

    config = CicloSecConfig.model_validate(
        {
            "docker": {
                "enabled": True,
                "allow_local_daemon": True,
                "images": [{"reference": "first:latest"}, {"reference": "second:latest"}],
            }
        }
    )
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    image = ContainerImage.objects.create(asset=asset, image_reference="first:latest")
    user = get_user_model().objects.create_user(username="admin-image", is_staff=True)
    client = APIClient()
    client.force_authenticate(user=user)
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_container_image_task, "delay", sent.append)
    response = enable(client, asset)
    assert response.status_code == 202
    update_container_image_source(image, image_reference="second:latest")
    monkeypatch.setattr(
        services, "resolve_local_docker_image", lambda *_args, **_kwargs: pytest.fail("docker")
    )
    scan = services.scan_registered_container_image(response.data["scan_id"])
    assert scan.status == ScanRun.Status.FAILED
    assert "scheduled_source_changed" in scan.metadata["diagnostic_codes"]


def test_disabling_does_not_cancel_queued_work_and_web_requires_staff(
    scheduling_case: tuple[Asset, APIClient, list[int]], client: Client
) -> None:
    asset, api, sent = scheduling_case
    response = enable(api, asset)
    scan_id = response.data["scan_id"]
    user = get_user_model().objects.create_user(username="viewer")
    client.force_login(user)
    assert client.post(f"/assets/{asset.pk}/schedule/", {"enabled": "false"}).status_code == 403
    assert "Habilitar programación" not in client.get(f"/assets/{asset.pk}/").content.decode()
    assert (
        api.post(
            f"/api/assets/{asset.pk}/scan-schedule/", {"enabled": False}, format="json"
        ).status_code
        == 200
    )
    assert ScanRun.objects.get(pk=scan_id).status == ScanRun.Status.QUEUED
    process_schedule(asset.pk)
    assert len(sent) == 1


def test_large_valid_scan_interval_does_not_overflow(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    from ciclosec.common.models import ConfigurationState

    asset, api, sent = scheduling_case
    response = enable(api, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    scan.status = ScanRun.Status.SUCCEEDED
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "finished_at"])
    ConfigurationState.objects.filter(pk=1).update(
        overrides={"scanning.schedules.repositories": "999999999d"}
    )

    process_schedule(asset.pk)
    assert ScanRun.objects.filter(asset=asset).count() == 1
    assert sent == [scan.pk]
    assert ScanSchedule.objects.get(asset=asset).paused_reason == ""


def test_scheduled_cancellation_pauses_instead_of_retrying(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, api, sent = scheduling_case
    response = enable(api, asset)
    scan_id = response.data["scan_id"]
    assert (
        api.post(
            f"/api/scans/{scan_id}/cancel-queued/", {"confirm": True}, format="json"
        ).status_code
        == 200
    )
    process_schedule(asset.pk)
    assert ScanSchedule.objects.get(asset=asset).paused_reason == "scan_cancelled"
    assert len(sent) == 1


def test_due_scan_waits_for_queue_capacity(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    from django.conf import settings

    asset, api, sent = scheduling_case
    response = enable(api, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    schedule = ScanSchedule.objects.get(asset=asset)
    schedule.activated_at = timezone.now() - timedelta(days=4)
    schedule.save(update_fields=["activated_at"])
    scan.status = ScanRun.Status.SUCCEEDED
    scan.finished_at = timezone.now() - timedelta(days=2)
    scan.save(update_fields=["status", "finished_at"])
    settings.CICLOSEC_CONFIG.scanning.execution.max_queued_scans = 1
    other = Asset.objects.create(name="busy", kind=Asset.Kind.REPOSITORY)
    occupied = ScanRun.objects.create(asset=other, scanner_name="test")
    process_schedule(asset.pk)
    assert len(sent) == 1
    occupied.status = ScanRun.Status.CANCELLED
    occupied.finished_at = timezone.now()
    occupied.save(update_fields=["status", "finished_at"])
    process_schedule(asset.pk)
    assert len(sent) == 2


def test_schedule_web_action_requires_csrf(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    asset, api, sent = scheduling_case
    user = get_user_model().objects.get(username="admin")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    url = f"/assets/{asset.pk}/schedule/"
    assert client.post(url, {"enabled": "true", "confirm": "true"}).status_code == 403
    response = client.get(f"/assets/{asset.pk}/")
    assert "Habilitar programación" in response.content.decode()
    fingerprint = api.get(f"/api/assets/{asset.pk}/scan-schedule/").data["source_fingerprint"]
    csrf_token = client.cookies["csrftoken"].value
    assert (
        client.post(
            url,
            {"enabled": "true", "confirm": "true", "source_fingerprint": fingerprint},
            HTTP_X_CSRFTOKEN=csrf_token,
        ).status_code
        == 302
    )
    assert len(sent) == 1


def test_concurrent_schedule_pollers_create_one_scan(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    from celery import Celery, current_app

    if connection.vendor != "postgresql":
        pytest.skip("Row locking requires PostgreSQL")
    asset, client, sent = scheduling_case
    response = enable(client, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    schedule = ScanSchedule.objects.get(asset=asset)
    schedule.activated_at = timezone.now() - timedelta(days=4)
    schedule.save(update_fields=["activated_at"])
    scan.status = ScanRun.Status.SUCCEEDED
    scan.finished_at = timezone.now() - timedelta(days=2)
    scan.save(update_fields=["status", "finished_at"])
    barrier = threading.Barrier(2)

    def poll() -> None:
        close_old_connections()
        previous_app = current_app._get_current_object()
        worker_app = Celery("test-poller-context", broker="memory://", backend="cache+memory://")
        try:
            barrier.wait(timeout=10)
            process_schedule(asset.pk)
        finally:
            previous_app.set_current()
            worker_app.close()
            connections["default"].close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        list(executor.map(lambda _: poll(), range(2)))
    assert len(sent) == 2
    assert ScanRun.objects.filter(asset=asset, status=ScanRun.Status.QUEUED).count() == 1


def test_schedule_rejects_activation_without_scanner_network_authorization(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    from django.conf import settings

    asset, client, sent = scheduling_case
    settings.CICLOSEC_CONFIG.scanning.execution.allow_repository_scanners_with_network = False

    response = enable(client, asset)

    assert response.status_code == 403
    assert response.data["code"] == "repository_scanner_network_not_authorized"
    assert not ScanRun.objects.filter(asset=asset).exists()
    assert not ScanSchedule.objects.filter(asset=asset).exists()
    assert sent == []


def test_due_schedule_pauses_if_scanner_network_authorization_is_removed(
    scheduling_case: tuple[Asset, APIClient, list[int]],
) -> None:
    from django.conf import settings

    asset, client, sent = scheduling_case
    response = enable(client, asset)
    scan = ScanRun.objects.get(pk=response.data["scan_id"])
    scan.status = ScanRun.Status.SUCCEEDED
    scan.finished_at = timezone.now() - timedelta(days=2)
    scan.save(update_fields=["status", "finished_at"])
    schedule = ScanSchedule.objects.get(asset=asset)
    schedule.activated_at = timezone.now() - timedelta(days=3)
    schedule.save(update_fields=["activated_at"])
    settings.CICLOSEC_CONFIG.scanning.execution.allow_repository_scanners_with_network = False

    process_schedule(asset.pk)

    schedule = ScanSchedule.objects.get(asset=asset)
    assert schedule.paused_reason == "repository_network_disabled"
    assert client.get(f"/api/assets/{asset.pk}/scan-schedule/").data["status"] == "paused"
    assert sent == [scan.pk]
    assert ScanRun.objects.filter(asset=asset).count() == 1
    settings.CICLOSEC_CONFIG.scanning.execution.allow_repository_scanners_with_network = True
    process_schedule(asset.pk)
    assert sent == [scan.pk]
    resumed = enable(client, asset)
    assert resumed.status_code == 202
    assert len(sent) == 2


def test_scheduled_dispatch_and_pause_with_isolated_celery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from celery import Celery
    from celery.contrib.testing.worker import start_worker
    from django.conf import settings

    from ciclosec.scanners.process import ScannerExecutionError
    from ciclosec.scans.scheduling import process_schedules

    redis_url = os.environ.get("CICLOSEC_TEST_REDIS_URL")
    if not redis_url or connection.vendor != "postgresql":
        pytest.skip("Requires isolated PostgreSQL and CICLOSEC_TEST_REDIS_URL")
    parsed = urlparse(redis_url)
    if parsed.scheme != "redis" or parsed.hostname != "127.0.0.1":
        pytest.fail("CICLOSEC_TEST_REDIS_URL must point to an isolated loopback Redis")
    config = CicloSecConfig()
    config.scanning.execution.allow_repository_scanners_with_network = True
    config.github.allowed_credential_envs = ["TEST_SCHEDULE_TOKEN"]
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(
        asset=asset,
        owner="example",
        repository_name="repo",
        credential_env="TEST_SCHEDULE_TOKEN",
    )
    user = get_user_model().objects.create_user(username="celery-admin", is_staff=True)
    client = APIClient()
    client.force_authenticate(user=user)
    monkeypatch.setenv("TEST_SCHEDULE_TOKEN", "test-token")

    def failed_checkout(*_args: object, **_kwargs: object) -> None:
        raise ScannerExecutionError("simulated checkout failure")

    monkeypatch.setattr(services, "checkout_github_repository", failed_checkout)
    identifier = uuid.uuid4().hex
    queue = f"test-scheduling-{identifier}"
    app = Celery("ciclosec-schedule-test", broker=redis_url, backend=redis_url)

    @app.task(bind=True, name=f"test.schedule.scan.{identifier}")
    def scan_task(task: object, scan_id: int) -> dict[str, object]:
        return tasks._run_scan(task, scan_id, services.scan_registered_repository)

    @app.task(name=f"test.schedule.poll.{identifier}")
    def poll_task() -> None:
        process_schedules()

    submitted = []

    def submit(scan_id: int) -> None:
        submitted.append(scan_task.apply_async(args=(scan_id,), queue=queue))

    monkeypatch.setattr(tasks.scan_repository_task._get_current_object(), "delay", submit)
    try:
        response = enable(client, asset)
        assert response.status_code == 202
        assert len(submitted) == 1
        with start_worker(app, pool="solo", queues=[queue], perform_ping_check=False):
            outcome = submitted[0].get(timeout=15, disable_sync_subtasks=False)
            assert outcome["status"] == ScanRun.Status.FAILED
            poll_task.apply_async(queue=queue).get(timeout=15, disable_sync_subtasks=False)
    finally:
        app.close()
    assert ScanSchedule.objects.get(asset=asset).paused_reason == "scan_failed_or_partial"
    assert ScanRun.objects.filter(asset=asset).count() == 1
