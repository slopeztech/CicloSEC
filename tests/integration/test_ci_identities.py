"""Project-scoped pipeline credential lifecycle."""

import hashlib
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import timedelta
from threading import Event

import pytest
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.ci_identities import (
    authenticate_ci_identity,
    create_ci_identity,
    revoke_ci_identity,
    rotate_ci_identity,
)
from ciclosec.assets.models import CIIdentity
from ciclosec.assets.portfolio import save_project


@pytest.mark.django_db
def test_ci_secret_is_scoped_hashed_and_not_audited() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    other = save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    identity, secret = create_ci_identity(
        actor_id=admin.pk, project_id=project.pk, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1), can_import_sbom=True,
        can_export_sbom=False,
    )
    assert identity.secret_sha256 == hashlib.sha256(secret.encode("ascii")).hexdigest()
    assert secret not in str(list(CIIdentity.objects.values()))
    assert not any(secret in entry.change_message for entry in LogEntry.objects.all())
    with transaction.atomic():
        assert authenticate_ci_identity(secret, project.pk, "import_sbom").pk == identity.pk
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(secret, other.pk, "import_sbom")
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(secret, project.pk, "export_sbom")
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(secret + "x", project.pk, "import_sbom")


@pytest.mark.django_db
def test_rotation_expiry_and_revocation_invalidate_old_credentials() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    future = timezone.now() + timedelta(days=1)
    identity, old_secret = create_ci_identity(
        actor_id=admin.pk, project_id=project.pk, name="pipeline", expires_at=future,
        can_import_sbom=True, can_export_sbom=True,
    )
    new_secret = rotate_ci_identity(actor_id=admin.pk, identity_id=identity.pk, expires_at=future)
    assert new_secret != old_secret
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(old_secret, project.pk, "import_sbom")
    with transaction.atomic():
        assert authenticate_ci_identity(new_secret, project.pk, "export_sbom").pk == identity.pk
    CIIdentity.objects.filter(pk=identity.pk).update(expires_at=timezone.now())
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(new_secret, project.pk, "export_sbom")
    renewed = rotate_ci_identity(actor_id=admin.pk, identity_id=identity.pk, expires_at=future)
    revoke_ci_identity(actor_id=admin.pk, identity_id=identity.pk)
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(renewed, project.pk, "export_sbom")
    with pytest.raises(ValidationError):
        rotate_ci_identity(actor_id=admin.pk, identity_id=identity.pk, expires_at=future)


@pytest.mark.django_db
def test_ci_identity_api_shows_secret_only_on_creation_and_rotation() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    reader = get_user_model().objects.create_user(username="reader")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    expiry = (timezone.now() + timedelta(days=1)).isoformat()
    data = {
        "name": "pipeline", "project_id": project.pk, "expires_at": expiry,
        "can_import_sbom": True, "can_export_sbom": False,
    }
    client = APIClient()
    client.force_authenticate(reader)
    assert client.post("/api/admin/ci-identities/", {**data, "confirm": True},
                       format="json").status_code == 403
    client.force_authenticate(admin)
    assert client.post("/api/admin/ci-identities/", data, format="json").status_code == 400
    response = client.post(
        "/api/admin/ci-identities/", {**data, "confirm": True}, format="json"
    )
    assert response.status_code == 201
    assert "no-store" in response["Cache-Control"]
    token = response.data["token"]
    identity_id = response.data["id"]
    listing = client.get("/api/admin/ci-identities/")
    assert listing.status_code == 200 and listing.data["total"] == 1
    assert token not in str(listing.data)
    assert "token" not in listing.data["items"][0]
    rotated = client.post(
        f"/api/admin/ci-identities/{identity_id}/rotate/",
        {"expires_at": expiry, "confirm": True}, format="json",
    )
    assert rotated.status_code == 200 and rotated.data["token"] != token
    assert client.post(
        f"/api/admin/ci-identities/{identity_id}/revoke/", {"confirm": True}, format="json"
    ).status_code == 204
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(rotated.data["token"], project.pk, "import_sbom")


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_ci_revocation_waits_for_inflight_authorization() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent CI authorization requires PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    identity, secret = create_ci_identity(
        actor_id=admin.pk, project_id=project.pk, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=False,
    )
    authenticated, release, revoking = Event(), Event(), Event()

    def operation() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                authenticate_ci_identity(secret, project.pk, "import_sbom")
                authenticated.set()
                assert release.wait(timeout=10)
        finally:
            connection.close()

    def revoke() -> None:
        close_old_connections()
        try:
            revoking.set()
            revoke_ci_identity(actor_id=admin.pk, identity_id=identity.pk)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(operation)
        assert authenticated.wait(timeout=10)
        pending = pool.submit(revoke)
        assert revoking.wait(timeout=10)
        with pytest.raises(TimeoutError):
            pending.result(timeout=0.25)
        release.set()
        running.result(timeout=30)
        pending.result(timeout=30)
    with transaction.atomic(), pytest.raises(PermissionDenied):
        authenticate_ci_identity(secret, project.pk, "import_sbom")
