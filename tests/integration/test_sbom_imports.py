"""Durable SBOM import lifecycle without external services."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection
from django.utils import timezone

from ciclosec.assets.ci_identities import (
    create_ci_identity,
    revoke_ci_identity,
    rotate_ci_identity,
)
from ciclosec.assets.models import Asset, ProjectVersion
from ciclosec.assets.portfolio import create_project_version, save_project
from ciclosec.findings import policies
from ciclosec.findings.tasks import (
    evaluate_security_policy_scan_task,
    reevaluate_findings_task,
)
from ciclosec.inventory.imports import (
    MAX_ACTIVE_IMPORTS,
    ImportConflict,
    ImportQueueFull,
    cancel_import,
    claim_import,
    complete_import,
    create_ci_import,
    create_import,
    process_import,
)
from ciclosec.inventory.models import SBOMDocument, SBOMImport
from ciclosec.inventory.sbom import SBOMValidationError, export_original_sbom, parse_sbom
from ciclosec.inventory.tasks import process_sbom_import_task, recover_sbom_imports_task
from ciclosec.notifications.models import NotificationEvent, NotificationRoute
from ciclosec.scans.models import ScanRun

FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"


@pytest.fixture
def scope() -> tuple[int, Asset, int]:
    admin = get_user_model().objects.create_superuser(username="sbom-admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    return admin.pk, asset, version.pk


def _create(
    scope: tuple[int, Asset, int], *, key: str = "job-1", payload: bytes | None = None,
) -> SBOMImport:
    actor_id, asset, version_id = scope
    return create_import(
        actor_id=actor_id, asset_id=asset.pk, version_id=version_id,
        idempotency_key=key, sbom_format=SBOMDocument.Format.CYCLONEDX,
        payload=FIXTURE.read_bytes() if payload is None else payload,
    )


@pytest.mark.django_db
def test_import_is_idempotent_and_does_not_cross_project_scope(
    scope: tuple[int, Asset, int],
) -> None:
    job = _create(scope)
    assert _create(scope).pk == job.pk
    assert job.idempotency_key_sha256 != "job-1"
    with pytest.raises(ImportConflict):
        _create(scope, payload=b"different")
    actor_id, asset, _ = scope
    other = save_project(actor_id=actor_id, name="B", parent_id=None, archived=False)
    other_version = create_project_version(actor_id=actor_id, project_id=other.pk, name="1")
    with pytest.raises(ValidationError):
        create_import(
            actor_id=actor_id, asset_id=asset.pk, version_id=other_version.pk,
            idempotency_key="other", sbom_format="cyclonedx", payload=b"{}",
        )
    reader = get_user_model().objects.create_user(username="reader")
    with pytest.raises(PermissionDenied):
        create_import(
            actor_id=reader.pk, asset_id=asset.pk, version_id=other_version.pk,
            idempotency_key="other", sbom_format="cyclonedx", payload=b"{}",
        )


@pytest.mark.django_db
def test_import_queue_is_bounded_and_existing_request_can_be_retried(
    scope: tuple[int, Asset, int],
) -> None:
    first = _create(scope)
    for index in range(MAX_ACTIVE_IMPORTS - 1):
        _create(scope, key=f"queued-{index}")
    assert _create(scope).pk == first.pk
    with pytest.raises(ImportQueueFull):
        _create(scope, key="overflow")


@pytest.mark.django_db
def test_successful_import_preserves_original_and_does_not_claim_a_scan_was_run(
    scope: tuple[int, Asset, int], monkeypatch: pytest.MonkeyPatch,
) -> None:
    actor_id, asset, _ = scope
    policies.create_policy(
        actor_id=actor_id,
        name="Imported SBOM policy",
        scope="project",
        project_id=asset.project_id,
        rules={
            "rules": [{
                "id": "severity-gate",
                "type": "severity_threshold",
                "minimum": "high",
                "outcome": "fail",
            }]
        },
    )
    dispatched: list[int] = []
    monkeypatch.setattr(evaluate_security_policy_scan_task, "delay", dispatched.append)
    job = _create(scope)
    process_import(job.pk)
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.SUCCEEDED
    assert job.scan_run is not None
    assert dispatched == [job.scan_run_id]
    assert job.scan_run.status == ScanRun.Status.PARTIAL
    assert job.scan_run.project_version_id == scope[2]
    assert NotificationEvent.objects.filter(
        event_type=NotificationRoute.EventType.IMPORT_SUCCEEDED,
        dedupe_key=f"sbom-import:{job.pk}",
        project_id=asset.project_id,
    ).exists()
    document = job.scan_run.sbom_documents.get()
    assert export_original_sbom(document) == FIXTURE.read_bytes()
    assert document.occurrences.count() == 2
    process_import(job.pk)
    assert SBOMDocument.objects.count() == 1
    assert ScanRun.objects.count() == 1
    ProjectVersion.objects.filter(pk=scope[2]).update(archived=True)
    assert _create(scope).pk == job.pk


@pytest.mark.django_db
def test_invalid_import_fails_without_creating_a_scan(scope: tuple[int, Asset, int]) -> None:
    job = _create(scope, payload=b"not a valid sbom")
    process_import(job.pk)
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.FAILED
    assert job.error_code == "invalid_sbom"
    assert ScanRun.objects.count() == 0


@pytest.mark.django_db
def test_import_rejects_a_parsed_document_from_different_bytes(
    scope: tuple[int, Asset, int],
) -> None:
    job = _create(scope)
    claim = claim_import(job.pk)
    assert claim is not None
    parsed = parse_sbom("cyclonedx", FIXTURE.read_bytes() + b"\n")
    with pytest.raises(SBOMValidationError, match="does not match"):
        complete_import(job.pk, claim, parsed)
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.PROCESSING
    assert ScanRun.objects.count() == 0


@pytest.mark.django_db
def test_expired_or_cancelled_claim_cannot_publish(scope: tuple[int, Asset, int]) -> None:
    job = _create(scope)
    first = claim_import(job.pk)
    assert first is not None
    assert claim_import(job.pk) is None
    SBOMImport.objects.filter(pk=job.pk).update(lease_until=timezone.now() - timedelta(seconds=1))
    second = claim_import(job.pk)
    assert second is not None and second != first
    parsed = parse_sbom("cyclonedx", FIXTURE.read_bytes())
    assert not complete_import(job.pk, first, parsed)
    cancel_import(actor_id=scope[0], import_id=job.pk)
    assert not complete_import(job.pk, second, parsed)
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.CANCELLED
    assert ScanRun.objects.count() == 0


@pytest.mark.django_db
def test_processing_rechecks_revoked_actor_and_changed_scope(scope: tuple[int, Asset, int]) -> None:
    job = _create(scope)
    get_user_model().objects.filter(pk=scope[0]).update(is_superuser=False)
    process_import(job.pk)
    job.refresh_from_db()
    assert (job.status, job.error_code) == (SBOMImport.Status.FAILED, "authorization_revoked")
    assert ScanRun.objects.count() == 0
    get_user_model().objects.filter(pk=scope[0]).update(is_superuser=True)
    second = _create(scope, key="second")
    ProjectVersion.objects.filter(pk=scope[2]).update(archived=True)
    process_import(second.pk)
    second.refresh_from_db()
    assert (second.status, second.error_code) == (SBOMImport.Status.FAILED, "scope_changed")
    assert ScanRun.objects.count() == 0


@pytest.mark.django_db
def test_ci_import_succeeds_in_its_project(scope: tuple[int, Asset, int]) -> None:
    actor_id, asset, version_id = scope
    _, token = create_ci_identity(
        actor_id=actor_id, project_id=asset.project_id, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=False,
    )
    job = create_ci_import(
        token=token, project_id=asset.project_id, asset_id=asset.pk, version_id=version_id,
        idempotency_key="key", sbom_format="cyclonedx", payload=FIXTURE.read_bytes(),
    )
    process_import(job.pk)
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.SUCCEEDED
    assert job.scan_run is not None
    assert export_original_sbom(job.scan_run.sbom_documents.get()) == FIXTURE.read_bytes()


@pytest.mark.django_db
@pytest.mark.parametrize("change", ["rotate", "revoke"])
def test_ci_import_rechecks_credential_before_publication(
    scope: tuple[int, Asset, int], change: str,
) -> None:
    actor_id, asset, version_id = scope
    expires = timezone.now() + timedelta(days=1)
    identity, token = create_ci_identity(
        actor_id=actor_id, project_id=asset.project_id, name="pipeline", expires_at=expires,
        can_import_sbom=True, can_export_sbom=False,
    )
    kwargs = {
        "token": token, "project_id": asset.project_id, "asset_id": asset.pk,
        "version_id": version_id, "idempotency_key": "ci-1", "sbom_format": "cyclonedx",
        "payload": FIXTURE.read_bytes(),
    }
    job = create_ci_import(**kwargs)
    assert create_ci_import(**kwargs).pk == job.pk
    if change == "rotate":
        rotate_ci_identity(actor_id=actor_id, identity_id=identity.pk, expires_at=expires)
    else:
        revoke_ci_identity(actor_id=actor_id, identity_id=identity.pk)
    process_import(job.pk)
    job.refresh_from_db()
    assert (job.status, job.error_code) == (SBOMImport.Status.FAILED, "authorization_revoked")
    assert ScanRun.objects.count() == 0


@pytest.mark.django_db
def test_ci_import_cannot_use_another_project(scope: tuple[int, Asset, int]) -> None:
    actor_id, asset, version_id = scope
    project = save_project(actor_id=actor_id, name="B", parent_id=None, archived=False)
    _, token = create_ci_identity(
        actor_id=actor_id, project_id=project.pk, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=False,
    )
    with pytest.raises(ValidationError):
        create_ci_import(
            token=token, project_id=project.pk, asset_id=asset.pk, version_id=version_id,
            idempotency_key="key", sbom_format="cyclonedx", payload=FIXTURE.read_bytes(),
        )
    assert not SBOMImport.objects.exists()


@pytest.mark.django_db
def test_recovery_dispatches_only_pending_or_expired_imports(
    scope: tuple[int, Asset, int], monkeypatch: pytest.MonkeyPatch,
) -> None:
    accepted = _create(scope)
    active = _create(scope, key="active")
    expired = _create(scope, key="expired")
    assert claim_import(active.pk) is not None
    assert claim_import(expired.pk) is not None
    SBOMImport.objects.filter(pk=expired.pk).update(
        lease_until=timezone.now() - timedelta(seconds=1)
    )
    dispatched: list[int] = []
    reevaluate_dispatched: list[bool] = []
    monkeypatch.setattr(process_sbom_import_task, "delay", dispatched.append)
    monkeypatch.setattr(
        reevaluate_findings_task, "delay", lambda: reevaluate_dispatched.append(True)
    )
    recover_sbom_imports_task()
    assert set(dispatched) == {accepted.pk, expired.pk}
    process_sbom_import_task(accepted.pk)
    accepted.refresh_from_db()
    assert accepted.status == SBOMImport.Status.SUCCEEDED
    assert reevaluate_dispatched == [True]


def test_import_recovery_is_scheduled() -> None:
    from ciclosec.project.celery import app

    entry = app.conf.beat_schedule["recover-sbom-imports"]
    assert entry["task"] == "ciclosec.inventory.tasks.recover_sbom_imports_task"
    assert entry["schedule"] == timedelta(minutes=1)


@pytest.mark.django_db
def test_expired_import_is_recovered_after_interruption(scope: tuple[int, Asset, int]) -> None:
    job = _create(scope)
    assert claim_import(job.pk) is not None
    SBOMImport.objects.filter(pk=job.pk).update(lease_until=timezone.now() - timedelta(seconds=1))
    process_import(job.pk)
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.SUCCEEDED
    assert ScanRun.objects.count() == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_concurrent_claims_only_grant_one_worker() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent claims require PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="sbom-admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    job = _create((admin.pk, asset, version.pk))
    barrier = Barrier(2)

    def claim() -> object:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return claim_import(job.pk)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(claim)
        second = pool.submit(claim)
        results = [first.result(timeout=30), second.result(timeout=30)]
    assert sum(result is not None for result in results) == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_concurrent_identical_submissions_create_one_import() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent submissions require PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="sbom-admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    barrier = Barrier(2)

    def submit() -> int:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return _create((admin.pk, asset, version.pk)).pk
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(submit)
        second = pool.submit(submit)
        assert first.result(timeout=30) == second.result(timeout=30)
    assert SBOMImport.objects.count() == 1
