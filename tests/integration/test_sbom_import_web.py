"""Administrator SBOM import UI."""

from pathlib import Path

import pytest
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client

from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import create_project_version, save_project
from ciclosec.inventory.imports import create_import, process_import
from ciclosec.inventory.models import SBOMImport

FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"


@pytest.mark.django_db
def test_admin_import_download_and_audit() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="Project A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    client = Client(enforce_csrf_checks=True)
    client.force_login(admin)
    page = client.get("/sbom/imports/")
    assert page.status_code == 200 and b"csrfmiddlewaretoken" in page.content
    data = {
        "asset": asset.pk, "version": version.pk, "format": "cyclonedx",
        "idempotency_key": "browser-job", "confirm": "on",
        "file": SimpleUploadedFile("sbom.json", FIXTURE.read_bytes()),
    }
    assert client.post("/sbom/imports/", data).status_code == 403
    data["file"] = SimpleUploadedFile("sbom.json", FIXTURE.read_bytes())
    response = client.post(
        "/sbom/imports/", data, HTTP_X_CSRFTOKEN=client.cookies["csrftoken"].value
    )
    assert response.status_code == 302
    job = SBOMImport.objects.get()
    assert job.status == SBOMImport.Status.ACCEPTED
    assert client.get(f"/sbom/imports/{job.pk}/original/").status_code == 409
    process_import(job.pk)
    response = client.get(f"/sbom/imports/{job.pk}/original/")
    assert response.status_code == 200 and response.content == FIXTURE.read_bytes()
    assert response["X-Content-SHA256"] == job.checksum_sha256
    assert "no-store" in response["Cache-Control"]
    assert LogEntry.objects.filter(
        object_id=str(job.pk), content_type__model="sbomimport",
        change_message="SBOM original download (UI)",
    ).exists()


@pytest.mark.django_db
def test_ui_rejects_non_admin_and_cross_project_import() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    reader = get_user_model().objects.create_user(username="reader", is_staff=True)
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    other = save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=other.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    client = Client()
    client.force_login(reader)
    assert client.get("/sbom/imports/").status_code == 403
    assert client.get("/sbom/imports/1/original/").status_code == 403
    client.force_login(admin)
    response = client.post("/sbom/imports/", {
        "asset": asset.pk, "version": version.pk, "format": "cyclonedx",
        "idempotency_key": "invalid", "confirm": "on",
        "file": SimpleUploadedFile("sbom.json", FIXTURE.read_bytes()),
    })
    assert response.status_code == 400
    assert not SBOMImport.objects.exists()


@pytest.mark.django_db
def test_admin_can_cancel_a_queued_import_only_with_confirmation() -> None:
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    job = create_import(
        actor_id=admin.pk, asset_id=asset.pk, version_id=version.pk,
        idempotency_key="cancel", sbom_format="cyclonedx", payload=FIXTURE.read_bytes(),
    )
    client = Client()
    client.force_login(admin)
    url = f"/sbom/imports/{job.pk}/cancel/"
    assert client.post(url).status_code == 400
    assert client.post(url, {"confirm": "true"}).status_code == 302
    job.refresh_from_db()
    assert job.status == SBOMImport.Status.CANCELLED
    assert client.get(f"/sbom/imports/{job.pk}/original/").status_code == 409
