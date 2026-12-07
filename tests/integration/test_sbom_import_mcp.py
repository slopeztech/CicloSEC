"""MCP SBOM permissions and import lifecycle."""

import base64
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path
from threading import Event

import pytest
from django.conf import settings
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.db import connection
from mcp.server.mcpserver.exceptions import ToolError

from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import create_project_version, save_project
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import update_configuration
from ciclosec.inventory.imports import create_import, process_import
from ciclosec.inventory.models import LicenseExportAuditEntry, SBOMImport
from ciclosec.mcp import server

FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_mcp_import_and_explicit_export_have_independent_permissions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    admin = get_user_model().objects.create_superuser(
        username="mcp-sbom", password="synthetic-test-password"
    )
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    path = tmp_path / "bom.json"
    path.write_bytes(FIXTURE.read_bytes())
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "synthetic-test-password")
    monkeypatch.setenv("CICLOSEC_MCP_SBOM_PATH", str(path))
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)

    with pytest.raises(ToolError, match="not authorized"):
        server.import_sbom(asset.pk, version.pk, "cyclonedx", "job", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_sbom_import", True)
    with pytest.raises(ToolError, match="confirmation"):
        server.import_sbom(asset.pk, version.pk, "cyclonedx", "job", False)
    result = server.import_sbom(asset.pk, version.pk, "cyclonedx", "job", True)
    job = SBOMImport.objects.get(pk=result["id"])
    assert result["status"] == "accepted"
    assert server.import_sbom(asset.pk, version.pk, "cyclonedx", "job", True)["id"] == job.pk
    assert server.list_sbom_imports()["total"] == 1
    assert server.get_sbom_import(job.pk)["status"] == "accepted"
    process_import(job.pk)
    with pytest.raises(ToolError, match="not authorized"):
        server.export_sbom_import(job.pk, True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_sbom_export", True)
    with pytest.raises(ToolError, match="confirmation"):
        server.export_sbom_import(job.pk, False)
    exported = server.export_sbom_import(job.pk, True).model_dump()
    assert base64.b64decode(exported["content"][0]["resource"]["blob"]) == FIXTURE.read_bytes()
    assert exported["structured_content"]["checksum_sha256"] == job.checksum_sha256
    assert LogEntry.objects.filter(
        content_type__model="sbomimport", object_id=str(job.pk),
        change_message="SBOM original download (MCP)",
    ).exists()
    with pytest.raises(ToolError, match="confirmation"):
        server.export_sbom_licenses(asset.pk, job.scan_run_id, False)
    license_export = server.export_sbom_licenses(asset.pk, job.scan_run_id, True)
    assert license_export.structured_content["row_count"] > 0
    assert LicenseExportAuditEntry.objects.filter(
        actor=admin, asset=asset, channel=LicenseExportAuditEntry.Channel.MCP
    ).exists()
    pending = server.import_sbom(asset.pk, version.pk, "cyclonedx", "cancel-job", True)
    with pytest.raises(ToolError, match="confirmation"):
        server.cancel_sbom_import(pending["id"], False)
    assert server.cancel_sbom_import(pending["id"], True) == {"cancelled": True}
    assert server.get_sbom_import(pending["id"])["status"] == "cancelled"


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_mcp_sbom_requires_superuser_and_rechecks_revoked_permission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_user(
        username="mcp-staff", password="synthetic-test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "synthetic-test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_sbom_import", True)
    with pytest.raises(ToolError, match="not authorized"):
        server.get_sbom_import(1)
    admin.is_superuser = True
    admin.save(update_fields=["is_superuser"])
    actor = server._sbom_operator("allow_sbom_import")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_sbom_import", False)
    monkeypatch.setattr(server, "_sbom_operator", lambda permission: actor)
    with pytest.raises(ToolError, match="not authorized"):
        server.get_sbom_import(1)


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_import_permission_revocation_waits_for_inflight_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent authorization requires PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    asset = Asset.objects.create(name="asset", kind=Asset.Kind.REPOSITORY, project=project)
    job = create_import(
        actor_id=admin.pk, asset_id=asset.pk, version_id=version.pk,
        idempotency_key="test", sbom_format="cyclonedx", payload=FIXTURE.read_bytes(),
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_sbom_import", True)
    monkeypatch.setattr(server, "_sbom_operator", lambda permission: admin)
    original = server._sbom_import_result
    acquired, release, revoking = Event(), Event(), Event()

    def blocked_result(item: SBOMImport) -> dict[str, int | str | None]:
        acquired.set()
        assert release.wait(timeout=10)
        return original(item)

    def revoke() -> None:
        try:
            revoking.set()
            revision = ConfigurationState.objects.get(pk=1).revision
            update_configuration(
                actor=admin, changes={"mcp.allow_sbom_import": False},
                expected_revision=revision, confirm=True, base=settings.CICLOSEC_CONFIG,
            )
        finally:
            connection.close()

    monkeypatch.setattr(server, "_sbom_import_result", blocked_result)
    with ThreadPoolExecutor(max_workers=2) as pool:
        reading = pool.submit(server.get_sbom_import, job.pk)
        assert acquired.wait(timeout=10)
        revocation = pool.submit(revoke)
        assert revoking.wait(timeout=10)
        with pytest.raises(TimeoutError):
            revocation.result(timeout=0.25)
        release.set()
        assert reading.result(timeout=30)["id"] == job.pk
        revocation.result(timeout=30)
    with pytest.raises(ToolError, match="not authorized"):
        server.get_sbom_import(job.pk)
