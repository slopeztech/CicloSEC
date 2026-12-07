"""CI import and original-download authorization over the REST API."""

from datetime import timedelta
from pathlib import Path

import pytest
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.ci_identities import create_ci_identity, revoke_ci_identity
from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import create_project_version, save_project
from ciclosec.inventory.imports import process_import
from ciclosec.inventory.models import SBOMImport
from ciclosec.inventory.sbom import MAX_SBOM_SIZE_BYTES

FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"


@pytest.mark.django_db
def test_ci_can_import_and_download_only_from_its_project() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    first = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    other = save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=first.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=first)
    identity, token = create_ci_identity(
        actor_id=admin.pk, project_id=first.pk, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=True,
    )
    other_identity, other_token = create_ci_identity(
        actor_id=admin.pk, project_id=first.pk, name="other",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=True,
    )
    export_identity, export_token = create_ci_identity(
        actor_id=admin.pk, project_id=first.pk, name="export-only",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False, can_export_sbom=True,
    )
    _, different_project_token = create_ci_identity(
        actor_id=admin.pk, project_id=other.pk, name="other-project",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False, can_export_sbom=True,
    )
    client = APIClient()
    url = f"/api/ci/projects/{first.pk}/sbom-imports/"

    def upload(key: str = "job-1", payload: bytes | None = None):
        body = FIXTURE.read_bytes() if payload is None else payload
        return client.post(
            url,
            {
                "asset_id": asset.pk, "version_id": version.pk, "format": "cyclonedx",
                "idempotency_key": key, "file": SimpleUploadedFile("sbom.json", body),
            },
            format="multipart",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )

    assert client.get(url).status_code == 405
    response = upload()
    assert response.status_code == 202
    job_id = response.data["id"]
    assert response.data["status"] == "accepted"
    assert upload().data["id"] == job_id
    assert upload(payload=b"changed").status_code == 409
    assert SBOMImport.objects.count() == 1
    job_url = f"{url}{job_id}/"
    assert client.get(job_url, HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 200
    assert client.get(job_url, HTTP_AUTHORIZATION=f"Bearer {other_token}").status_code == 404
    assert client.get(
        f"/api/ci/projects/{other.pk}/sbom-imports/{job_id}/",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    ).status_code == 401
    assert client.get(
        "/api/assets/", HTTP_AUTHORIZATION=f"Bearer {token}"
    ).status_code in (401, 403)
    assert client.get(
        f"{job_url}original/", HTTP_AUTHORIZATION=f"Bearer {token}"
    ).status_code == 409
    process_import(job_id)
    downloaded = client.get(f"{job_url}original/", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert downloaded.status_code == 200
    assert downloaded.content == FIXTURE.read_bytes()
    assert downloaded["X-Content-SHA256"] == response.data["checksum_sha256"]
    assert "no-store" in downloaded["Cache-Control"]
    assert client.get(
        f"{job_url}original/", HTTP_AUTHORIZATION=f"Bearer {other_token}"
    ).content == FIXTURE.read_bytes()
    assert client.get(
        f"{job_url}original/", HTTP_AUTHORIZATION=f"Bearer {export_token}"
    ).content == FIXTURE.read_bytes()
    assert client.get(
        f"/api/ci/projects/{other.pk}/sbom-imports/{job_id}/original/",
        HTTP_AUTHORIZATION=f"Bearer {different_project_token}",
    ).status_code == 404
    audit = LogEntry.objects.filter(object_id=str(job_id), content_type__model="sbomimport")
    assert any("SBOM download" in entry.change_message for entry in audit)
    assert any(str(other_identity.pk) in entry.change_message for entry in audit)
    assert any(str(export_identity.pk) in entry.change_message for entry in audit)
    assert all(token not in entry.change_message for entry in audit)
    revoke_ci_identity(actor_id=admin.pk, identity_id=identity.pk)
    assert client.get(job_url, HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 401
    assert client.get(
        f"{job_url}original/", HTTP_AUTHORIZATION=f"Bearer {token}"
    ).status_code == 401


@pytest.mark.django_db
def test_ci_download_requires_explicit_export_permission() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    _, token = create_ci_identity(
        actor_id=admin.pk, project_id=project.pk, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=False,
    )
    client = APIClient()
    url = f"/api/ci/projects/{project.pk}/sbom-imports/1/original/"
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {token}").status_code == 401


@pytest.mark.django_db
def test_ci_upload_rejects_bad_lengths_and_duplicate_fields() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    _, token = create_ci_identity(
        actor_id=admin.pk, project_id=project.pk, name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True, can_export_sbom=False,
    )
    client = APIClient()
    url = f"/api/ci/projects/{project.pk}/sbom-imports/"
    headers = {"HTTP_AUTHORIZATION": f"Bearer {token}"}
    assert client.post(url, {}, format="multipart", CONTENT_LENGTH="", **headers).status_code == 411
    assert client.post(
        url, {}, format="multipart",
        CONTENT_LENGTH=str(MAX_SBOM_SIZE_BYTES + 65537), **headers,
    ).status_code == 413
    response = client.post(
        url,
        {
            "asset_id": ["1", "2"], "version_id": "1", "format": "cyclonedx",
            "idempotency_key": "key", "file": SimpleUploadedFile("sbom.json", b"{}"),
        },
        format="multipart", **headers,
    )
    assert response.status_code == 400
    assert not SBOMImport.objects.exists()
