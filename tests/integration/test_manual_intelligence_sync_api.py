"""Manual intelligence API tests with a stubbed broker and isolated database."""

from threading import Event, Thread
from types import SimpleNamespace

import pytest
from celery.exceptions import Reject, Retry
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import DatabaseError, IntegrityError, connection, connections, transaction
from django.test import Client
from kombu.exceptions import OperationalError
from rest_framework.test import APIClient

from ciclosec.intelligence import tasks
from ciclosec.intelligence.manual_sync import retry_manual_sync, track_manual_sync
from ciclosec.intelligence.manual_sync_service import (
    PROVIDER_TASKS,
    get_manual_sync_status,
    request_manual_sync,
)
from ciclosec.intelligence.models import ManualSyncAuditEntry, ManualSyncRequest
from ciclosec.intelligence.providers import SyncOutcome

URL = "/api/intelligence/sync/"


@pytest.fixture
def staff(db):
    return get_user_model().objects.create_user(username="staff", is_staff=True)


@pytest.fixture
def client_for_staff(staff):
    client = APIClient()
    client.force_authenticate(staff)
    return client


@pytest.fixture
def broker_stub(monkeypatch):
    sent = []
    for provider, task in PROVIDER_TASKS.items():

        def send(*, task_id, provider=provider):
            sent.append((provider, task_id))

        monkeypatch.setattr(task, "apply_async", send)
    return sent


@pytest.mark.django_db(transaction=True)
def test_permissions_and_confirmation(staff, client_for_staff, broker_stub):
    assert APIClient().post(URL, {"confirm": True}, format="json").status_code in (401, 403)
    client = APIClient()
    client.force_authenticate(get_user_model().objects.create_user(username="nonstaff"))
    assert client.post(URL, {"confirm": True}, format="json").status_code == 403
    for data in ({}, {"confirm": False}, {"confirm": "true"}, {"confirm": 1}, []):
        assert client_for_staff.post(URL, data, format="json").status_code == 400
    assert not broker_stub
    assert not ManualSyncRequest.objects.exists()
    assert not ManualSyncAuditEntry.objects.exists()
    with pytest.raises(ValueError):
        request_manual_sync(actor=staff, confirm=1)
    with pytest.raises(PermissionDenied):
        request_manual_sync(actor=None, confirm=True)
    staff.is_active = False
    with pytest.raises(PermissionDenied):
        get_manual_sync_status(actor=staff)


@pytest.mark.django_db(transaction=True)
def test_post_get_and_duplicate(client_for_staff, broker_stub, monkeypatch):
    monkeypatch.setattr(
        "ciclosec.intelligence.manual_sync_service.connection.vendor",
        "postgresql",
    )
    before = client_for_staff.get(URL)
    assert all(p["status"] == "never_requested" for p in before.data["providers"])
    response = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert response.status_code == 202
    rows = response.data["providers"]
    assert len(rows) == len(broker_stub) == len(PROVIDER_TASKS)
    assert all(p["status"] == "queued" and p["id"] and p["task_id"] for p in rows)
    assert {(p["provider"], p["task_id"]) for p in rows} == set(broker_stub)

    duplicate = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert duplicate.status_code == 409
    assert len(broker_stub) == len(PROVIDER_TASKS)
    assert all(p["duplicate"] and p["status"] == "queued" for p in duplicate.data["providers"])
    assert client_for_staff.get(URL).data["providers"] == rows


@pytest.mark.django_db(transaction=True)
def test_post_can_target_one_provider(client_for_staff, broker_stub, monkeypatch):
    monkeypatch.setattr(
        "ciclosec.intelligence.manual_sync_service.connection.vendor",
        "postgresql",
    )
    response = client_for_staff.post(
        URL,
        {"confirm": True, "provider": "osv"},
        format="json",
    )

    assert response.status_code == 202
    assert [item["provider"] for item in response.data["providers"]] == ["osv"]
    assert [provider for provider, _ in broker_stub] == ["osv"]
    assert list(ManualSyncRequest.objects.values_list("provider", flat=True)) == ["osv"]
    assert list(ManualSyncAuditEntry.objects.values_list("provider", flat=True)) == ["osv"]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("provider", ["unknown", ["osv"]])
def test_post_rejects_unknown_provider(client_for_staff, broker_stub, provider):
    response = client_for_staff.post(
        URL,
        {"confirm": True, "provider": provider},
        format="json",
    )

    assert response.status_code == 400
    assert response.data == {"detail": "Invalid intelligence provider."}
    assert not broker_stub
    assert not ManualSyncRequest.objects.exists()
    assert not ManualSyncAuditEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_uncertain_delivery_stays_reserved_and_hides_broker_error(
    client_for_staff, broker_stub, monkeypatch
):
    def fail(**kwargs):
        raise OperationalError("secret broker credential")

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", fail)
    response = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert response.status_code == 503
    item = next(p for p in response.data["providers"] if p["provider"] == "nvd")
    assert item["status"] == "uncertain"
    assert item["error"] == "delivery_uncertain"
    assert "secret" not in str(response.data)
    again = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert again.status_code == 503
    assert len(broker_stub) == len(PROVIDER_TASKS) - 1
    assert next(p for p in again.data["providers"] if p["provider"] == "nvd")["duplicate"]


@pytest.mark.django_db(transaction=True)
def test_worker_observation_and_redelivery(client_for_staff, broker_stub, monkeypatch):
    response = client_for_staff.post(URL, {"confirm": True}, format="json")
    row = next(p for p in response.data["providers"] if p["provider"] == "nvd")
    calls = []

    def sync():
        calls.append(True)
        return SyncOutcome("nvd", "partial", 1)

    monkeypatch.setattr(tasks, "sync_nvd", sync)
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    tasks.sync_nvd_task.push_request(id=row["task_id"], retries=0)
    try:
        tasks.sync_nvd_task.run()
    finally:
        tasks.sync_nvd_task.pop_request()
    status = next(p for p in client_for_staff.get(URL).data["providers"] if p["provider"] == "nvd")
    assert status["status"] == "partial"
    tasks.sync_nvd_task.push_request(id=row["task_id"], retries=0)
    try:
        tasks.sync_nvd_task.run()
    finally:
        tasks.sync_nvd_task.pop_request()
    assert calls == [True]
    new = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert new.status_code == 409  # Other providers remain queued.
    nvd = next(p for p in new.data["providers"] if p["provider"] == "nvd")
    assert not nvd["duplicate"] and nvd["id"] != row["id"]
    assert len(broker_stub) == len(PROVIDER_TASKS) + 1


@pytest.mark.django_db(transaction=True)
def test_retry_failure_and_concurrent_claim(client_for_staff, broker_stub):
    row = client_for_staff.post(URL, {"confirm": True}, format="json").data["providers"][0]
    task = SimpleNamespace(
        request=SimpleNamespace(id=row["task_id"], retries=0),
        retry=lambda **kwargs: (_ for _ in ()).throw(Retry()),
    )
    observed = []

    @track_manual_sync
    def running(task):
        observed.append(ManualSyncRequest.objects.get(pk=row["id"]).status)
        return {"status": "succeeded"}

    @track_manual_sync
    def retry(task):
        retry_manual_sync(task, exc=RuntimeError(), countdown=1)

    @track_manual_sync
    def fail(task):
        raise RuntimeError("sensitive exception")

    with pytest.raises(Retry):
        retry(task)
    assert ManualSyncRequest.objects.get(pk=row["id"]).status == "retrying"
    assert running(task) == {"status": "duplicate"}
    task.request.retries = 1
    with pytest.raises(RuntimeError):
        fail(task)
    assert ManualSyncRequest.objects.get(pk=row["id"]).status == "failed"
    assert running(task) == {"status": "duplicate"}
    assert observed == []


@pytest.mark.django_db(transaction=True)
def test_database_enforces_one_active_reservation(client_for_staff, broker_stub):
    from uuid import uuid4

    row = client_for_staff.post(URL, {"confirm": True}, format="json").data["providers"][0]
    with pytest.raises(IntegrityError), transaction.atomic():
        ManualSyncRequest.objects.create(
            provider=row["provider"], task_id=uuid4(), status=ManualSyncRequest.Status.RUNNING
        )


@pytest.mark.django_db(transaction=True)
def test_service_rejects_outer_transaction(staff, broker_stub):
    with transaction.atomic(), pytest.raises(RuntimeError):
        request_manual_sync(actor=staff, confirm=True)
    assert not broker_stub


@pytest.mark.django_db(transaction=True)
def test_service_rejects_database_without_partial_unique_indexes(staff, broker_stub, monkeypatch):
    monkeypatch.setattr(connection.features, "supports_partial_indexes", False)
    with pytest.raises(RuntimeError, match="cannot enforce"):
        request_manual_sync(actor=staff, confirm=True)
    assert not broker_stub


@pytest.mark.django_db(transaction=True)
def test_database_failure_is_sanitized(client_for_staff, broker_stub, monkeypatch):
    def fail(**kwargs):
        raise DatabaseError("sensitive database failure")

    monkeypatch.setattr("ciclosec.intelligence.api.request_manual_sync", fail)
    response = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert response.status_code == 503
    assert "sensitive" not in str(response.data)
    assert not broker_stub


@pytest.mark.django_db(transaction=True)
def test_unexpected_publication_error_is_not_misreported_as_confirmation(
    staff, broker_stub, monkeypatch
):
    def fail(**kwargs):
        raise ValueError("unexpected publisher bug")

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", fail)
    with pytest.raises(ValueError, match="publisher bug"):
        request_manual_sync(actor=staff, confirm=True)
    reservation = ManualSyncRequest.objects.get(provider="nvd")
    assert reservation.status == "dispatching"
    assert not broker_stub


@pytest.mark.django_db(transaction=True)
def test_session_auth_requires_csrf(staff, broker_stub):
    client = APIClient(enforce_csrf_checks=True)
    client.force_login(staff)
    assert client.post(URL, {"confirm": True}, format="json").status_code == 403
    assert not broker_stub


@pytest.mark.django_db(transaction=True)
def test_send_error_after_worker_completed_preserves_observed_state(
    client_for_staff, broker_stub, monkeypatch
):
    monkeypatch.setattr(
        tasks, "sync_nvd", lambda: SyncOutcome("nvd", "succeeded", 1, coverage_complete=True)
    )
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)

    def deliver_then_fail(*, task_id):
        tasks.sync_nvd_task.push_request(id=task_id, retries=0)
        try:
            tasks.sync_nvd_task.run()
        finally:
            tasks.sync_nvd_task.pop_request()
        raise OperationalError("sensitive broker failure")

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", deliver_then_fail)
    response = client_for_staff.post(URL, {"confirm": True}, format="json")
    item = next(p for p in response.data["providers"] if p["provider"] == "nvd")
    assert response.status_code == 202
    assert item["status"] == "succeeded" and item["error"] is None


@pytest.mark.django_db(transaction=True)
def test_uncertain_retry_keeps_reservation(client_for_staff, broker_stub):
    row = client_for_staff.post(URL, {"confirm": True}, format="json").data["providers"][0]

    def failed_send(**kwargs):
        raise Reject("sensitive broker failure")

    task = SimpleNamespace(request=SimpleNamespace(id=row["task_id"], retries=0), retry=failed_send)

    @track_manual_sync
    def run(task):
        retry_manual_sync(task, exc=RuntimeError(), countdown=1)

    with pytest.raises(Reject):
        run(task)
    reservation = ManualSyncRequest.objects.get(pk=row["id"])
    assert reservation.status == "uncertain" and reservation.attempt == 1
    again = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert again.status_code == 503
    assert next(p for p in again.data["providers"] if p["id"] == row["id"])["duplicate"]


@pytest.mark.django_db(transaction=True)
def test_overlapping_requests_share_committed_reservations(staff, broker_stub, monkeypatch):
    entered, release = Event(), Event()
    original_send = tasks.sync_nvd_task.apply_async

    def blocking_send(*, task_id):
        entered.set()
        assert release.wait(5)
        original_send(task_id=task_id)

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", blocking_send)
    results = []
    errors = []

    def first_request():
        try:
            results.append(request_manual_sync(actor=staff, confirm=True))
        except Exception as error:
            errors.append(error)
        finally:
            connections.close_all()

    thread = Thread(target=first_request)
    thread.start()
    try:
        assert entered.wait(5)
        second = request_manual_sync(actor=staff, confirm=True)
        assert all(item["duplicate"] for item in second["providers"])
    finally:
        release.set()
        thread.join(timeout=10)
    assert not thread.is_alive() and not errors
    assert len(results) == 1 and len(broker_stub) == len(PROVIDER_TASKS)
    assert ManualSyncRequest.objects.count() == len(PROVIDER_TASKS)


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize(
    ("role", "allowed"),
    [("reader", False), ("operator", True), ("superuser", True), ("inactive", False)],
)
@pytest.mark.parametrize("channel", ["web", "api"])
def test_manual_sync_role_matrix(role, allowed, channel, broker_stub):
    user = get_user_model().objects.create_user(
        username=role,
        is_staff=role in {"operator", "inactive"},
        is_superuser=role == "superuser",
        is_active=role != "inactive",
    )
    client = Client()
    client.force_login(user)
    if channel == "web":
        page = client.get("/intelligence/")
        if role != "inactive":
            assert (b"Solicitar actualizaci" in page.content) is allowed
        response = client.post("/intelligence/update/", {"confirm": "true"})
        expected = 302 if allowed or role == "inactive" else 403
    else:
        page = client.get(URL)
        assert page.status_code == (200 if allowed else 403)
        response = client.post(URL, data='{"confirm": true}', content_type="application/json")
        expected = 202 if allowed else 403
    assert response.status_code == expected
    assert len(broker_stub) == (len(PROVIDER_TASKS) if allowed else 0)
    assert ManualSyncRequest.objects.count() == (len(PROVIDER_TASKS) if allowed else 0)
    assert ManualSyncAuditEntry.objects.count() == (len(PROVIDER_TASKS) if allowed else 0)


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_intelligence_dashboard_can_request_one_provider(staff, broker_stub, monkeypatch):
    monkeypatch.setattr(
        "ciclosec.intelligence.manual_sync_service.connection.vendor",
        "postgresql",
    )
    client = Client()
    client.force_login(staff)

    page = client.get("/intelligence/")
    assert page.status_code == 200
    assert b'name="provider"' in page.content
    assert b"Todos los proveedores" in page.content

    response = client.post(
        "/intelligence/update/",
        {"confirm": "true", "provider": "osv"},
    )

    assert response.status_code == 302
    assert [provider for provider, _ in broker_stub] == ["osv"]
    assert list(ManualSyncRequest.objects.values_list("provider", flat=True)) == ["osv"]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("change", ["is_staff", "is_active"])
def test_manual_sync_rechecks_stale_actor(staff, broker_stub, change):
    get_user_model().objects.filter(pk=staff.pk).update(**{change: False})
    with pytest.raises(PermissionDenied):
        request_manual_sync(actor=staff, confirm=True)
    with pytest.raises(PermissionDenied):
        get_manual_sync_status(actor=staff)
    client = APIClient()
    client.force_authenticate(staff)
    assert client.get(URL).status_code == 403
    assert client.post(URL, {"confirm": True}, format="json").status_code == 403
    assert not broker_stub and not ManualSyncRequest.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("channel", ["internal", "mcp"])
def test_revocation_before_reservation_blocks_dispatch(staff, broker_stub, channel, monkeypatch):
    if connection.vendor != "postgresql":
        pytest.skip("Manual synchronization requires PostgreSQL row locking")
    if channel == "mcp":
        from django.conf import settings

        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", True)
        staff.is_superuser = True
        staff.save(update_fields=["is_superuser"])
    locked, attempted, release = Event(), Event(), Event()
    errors = []

    def revoke():
        try:
            with transaction.atomic():
                user = get_user_model().objects.select_for_update().get(pk=staff.pk)
                user.is_staff = False
                user.save(update_fields=["is_staff"])
                locked.set()
                if not release.wait(15):
                    raise TimeoutError("Reservation did not reach authorization lock")
        except Exception as error:
            errors.append(error)
        finally:
            connections.close_all()

    def request():
        try:

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and "auth_user" in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                try:
                    request_manual_sync(actor=staff, confirm=True, channel=channel)
                except PermissionDenied:
                    pass
                else:
                    errors.append(AssertionError("Revoked actor was authorized"))
        except Exception as error:
            errors.append(error)
        finally:
            connections.close_all()

    revocation = Thread(target=revoke)
    revocation.start()
    requester = None
    try:
        assert locked.wait(15)
        requester = Thread(target=request)
        requester.start()
        assert attempted.wait(15)
    finally:
        release.set()
        revocation.join(timeout=15)
        if requester is not None:
            requester.join(timeout=15)
    assert not revocation.is_alive() and requester is not None and not requester.is_alive()
    assert not errors and not broker_stub and not ManualSyncRequest.objects.exists()
    assert not ManualSyncAuditEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("channel", ["internal", "mcp"])
def test_revocation_after_reservation_does_not_cancel_dispatch(
    staff, broker_stub, monkeypatch, channel
):
    if channel == "mcp":
        from django.conf import settings

        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", True)
        staff.is_superuser = True
        staff.save(update_fields=["is_superuser"])
    original_send = tasks.sync_nvd_task.apply_async

    def revoke_then_send(*, task_id):
        assert not connection.in_atomic_block
        assert ManualSyncAuditEntry.objects.filter(actor=staff, outcome="reserved").count() == len(
            PROVIDER_TASKS
        )
        get_user_model().objects.filter(pk=staff.pk).update(is_staff=False)
        original_send(task_id=task_id)

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", revoke_then_send)
    result = request_manual_sync(actor=staff, confirm=True, channel=channel)
    assert len(broker_stub) == len(PROVIDER_TASKS)
    assert all(item["status"] == "queued" for item in result["providers"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_sync_rechecks_disabled_setting_before_reservation(staff, broker_stub, monkeypatch):
    from django.conf import settings

    from ciclosec.common.config import CicloSecConfig
    from ciclosec.common.models import ConfigurationState

    base = CicloSecConfig()
    base.mcp.allow_intelligence_sync = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", base)
    ConfigurationState.objects.filter(pk=1).update(
        revision=1, overrides={"mcp.allow_intelligence_sync": False}
    )
    with pytest.raises(PermissionDenied):
        request_manual_sync(actor=staff, confirm=True, channel="mcp")
    assert not broker_stub and not ManualSyncRequest.objects.exists()
    assert not ManualSyncAuditEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_disable_after_reservation_does_not_cancel_dispatch(staff, broker_stub, monkeypatch):
    from django.conf import settings

    from ciclosec.common.config import CicloSecConfig
    from ciclosec.common.settings_service import update_configuration

    base = CicloSecConfig()
    base.mcp.allow_intelligence_sync = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", base)
    admin = get_user_model().objects.create_superuser(username="sync-config-admin", password="test")
    original_send = tasks.sync_nvd_task.apply_async

    def disable_then_send(*, task_id):
        assert ManualSyncAuditEntry.objects.filter(actor=staff, outcome="reserved").count() == len(
            PROVIDER_TASKS
        )
        update_configuration(
            actor=admin,
            changes={"mcp.allow_intelligence_sync": False},
            expected_revision=0,
            confirm=True,
            base=base,
        )
        original_send(task_id=task_id)

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", disable_then_send)
    result = request_manual_sync(actor=staff, confirm=True, channel="mcp")
    assert len(broker_stub) == len(PROVIDER_TASKS)
    assert all(item["status"] == "queued" for item in result["providers"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("channel", ["web", "api", "mcp"])
def test_manual_sync_audits_actor_channel_and_duplicates(staff, broker_stub, monkeypatch, channel):
    if channel == "mcp":
        from django.conf import settings

        from ciclosec.mcp import server

        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", True)
        monkeypatch.setattr(server, "_intelligence_operator", lambda: staff)

        def request():
            return server.request_intelligence_sync(confirm=True)
    else:
        client = Client()
        client.force_login(staff)

        def request():
            if channel == "web":
                return client.post("/intelligence/update/", {"confirm": "true"})
            return client.post(URL, data='{"confirm": true}', content_type="application/json")

    request()
    request()
    entries = list(ManualSyncAuditEntry.objects.order_by("id"))
    assert len(entries) == 2 * len(PROVIDER_TASKS) and len(broker_stub) == len(PROVIDER_TASKS)
    assert {entry.actor_id for entry in entries} == {staff.pk}
    assert {entry.channel for entry in entries} == {channel}
    assert len({entry.request_id for entry in entries}) == 2
    count = len(PROVIDER_TASKS)
    for batch, outcome in ((entries[:count], "reserved"), (entries[count:], "duplicate")):
        assert len({entry.request_id for entry in batch}) == 1
        assert {entry.outcome for entry in batch} == {outcome}
        assert {entry.provider for entry in batch} == set(PROVIDER_TASKS)
        assert all(entry.reservation.provider == entry.provider for entry in batch)
    assert {entry.reservation_id for entry in entries[:count]} == {
        entry.reservation_id for entry in entries[count:]
    }


@pytest.mark.django_db(transaction=True)
def test_audit_failure_rolls_back_reservations_and_does_not_publish(
    client_for_staff, broker_stub, monkeypatch
):
    original = ManualSyncAuditEntry.objects.create
    calls = 0

    def fail_after_one(**kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise DatabaseError("sensitive-audit-detail")
        return original(**kwargs)

    monkeypatch.setattr(ManualSyncAuditEntry.objects, "create", fail_after_one)
    response = client_for_staff.post(URL, {"confirm": True}, format="json")
    assert response.status_code == 503
    assert "sensitive-audit-detail" not in str(response.data)
    assert not ManualSyncRequest.objects.exists()
    assert not ManualSyncAuditEntry.objects.exists()
    assert not broker_stub


@pytest.mark.django_db(transaction=True)
def test_audit_records_conflict_without_reservation(staff, broker_stub, monkeypatch):
    original = ManualSyncRequest.objects.create

    def conflict_for_nvd(**kwargs):
        if kwargs["provider"] == "nvd":
            raise IntegrityError("synthetic reservation conflict")
        return original(**kwargs)

    monkeypatch.setattr(ManualSyncRequest.objects, "create", conflict_for_nvd)
    result = request_manual_sync(actor=staff, confirm=True)
    nvd = next(item for item in result["providers"] if item["provider"] == "nvd")
    entry = ManualSyncAuditEntry.objects.get(provider="nvd")
    assert nvd["duplicate"] and nvd["status"] == "conflict"
    assert entry.outcome == "conflict" and entry.reservation is None
    assert entry.actor_id == staff.pk and entry.channel == "internal"
    assert len(broker_stub) == len(PROVIDER_TASKS) - 1


@pytest.mark.django_db(transaction=True)
def test_sync_audit_migration_preserves_existing_reservations():
    from uuid import uuid4

    from django.db.migrations.executor import MigrationExecutor

    old_target = [("intelligence", "0005_manualsyncrequest_delivery_error_providertaskattempt")]
    new_target = [("intelligence", "0006_manual_sync_audit")]
    executor = MigrationExecutor(connection)
    latest_targets = executor.loader.graph.leaf_nodes()
    try:
        executor.migrate(old_target)
        old_apps = executor.loader.project_state(old_target).apps
        reservation_model = old_apps.get_model("intelligence", "ManualSyncRequest")
        original = reservation_model.objects.create(
            provider="nvd", task_id=uuid4(), status="queued"
        )
        executor = MigrationExecutor(connection)
        executor.migrate(new_target)
        new_apps = executor.loader.project_state(new_target).apps
        migrated_reservation = new_apps.get_model("intelligence", "ManualSyncRequest")
        audit_entry = new_apps.get_model("intelligence", "ManualSyncAuditEntry")
        assert migrated_reservation.objects.filter(pk=original.pk, status="queued").exists()
        assert not audit_entry.objects.exists()
    finally:
        MigrationExecutor(connection).migrate(latest_targets)


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_sync_audit_is_read_only_for_superusers(staff, broker_stub):
    request_manual_sync(actor=staff, confirm=True)
    entry = ManualSyncAuditEntry.objects.first()
    assert entry is not None
    admin = get_user_model().objects.create_superuser(username="audit-admin", password="test-pass")
    client = Client()
    client.force_login(admin)
    base = "/admin/intelligence/manualsyncauditentry/"
    assert client.get(base).status_code == 200
    assert b"staff" in client.get(base).content
    assert client.get(f"{base}{entry.pk}/change/").status_code == 200
    assert client.post(f"{base}{entry.pk}/change/", {"outcome": "conflict"}).status_code == 403
    assert client.post(f"{base}{entry.pk}/delete/", {"post": "yes"}).status_code == 403
    assert client.post(f"{base}add/", {}).status_code == 403
    client.post(base, {"action": "delete_selected", "_selected_action": entry.pk, "post": "yes"})
    assert ManualSyncAuditEntry.objects.filter(pk=entry.pk).exists()
    client.force_login(staff)
    assert client.get(base).status_code == 302
