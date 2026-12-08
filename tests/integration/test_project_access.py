"""Project isolation on shared asset, scan, and report read paths."""

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import Client
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, Repository
from ciclosec.assets.portfolio import save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import Finding
from ciclosec.mcp import server as mcp_server
from ciclosec.scans.models import ScanRun
from ciclosec.web.models import WebPreferences


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_project_isolation_scopes_reads_across_ui_api_reports_and_mcp(monkeypatch) -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    reader = get_user_model().objects.create_user(
        username="project-reader", password="project-reader-password"
    )
    group = Group.objects.create(name="project-readers")
    reader.groups.add(group)
    visible_project = save_project(
        actor_id=admin.pk, name="Visible", parent_id=None, archived=False
    )
    hidden_project = save_project(
        actor_id=admin.pk, name="Hidden", parent_id=None, archived=False
    )
    set_group_grant(
        actor_id=admin.pk,
        project_id=visible_project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    visible_asset = Asset.objects.create(
        name="visible-asset", kind=Asset.Kind.REPOSITORY, project=visible_project
    )
    hidden_asset = Asset.objects.create(
        name="hidden-asset", kind=Asset.Kind.REPOSITORY, project=hidden_project
    )
    unassigned_asset = Asset.objects.create(
        name="unassigned-asset", kind=Asset.Kind.REPOSITORY
    )
    visible_repository = Repository.objects.create(
        asset=visible_asset, owner="visible", repository_name="repo"
    )
    Repository.objects.create(
        asset=hidden_asset, owner="hidden", repository_name="repo"
    )
    visible_scan = ScanRun.objects.create(asset=visible_asset, scanner_name="test")
    hidden_scan = ScanRun.objects.create(asset=hidden_asset, scanner_name="test")
    ScanRun.objects.create(asset=unassigned_asset, scanner_name="test")
    visible_finding = Finding.objects.create(
        scan_run=visible_scan,
        asset=visible_asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.SECRET,
        fingerprint="a" * 64,
    )
    hidden_finding = Finding.objects.create(
        scan_run=hidden_scan,
        asset=hidden_asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.SECRET,
        fingerprint="b" * 64,
    )
    ConfigurationState.objects.update_or_create(
        pk=1, defaults={"overrides": {"access.project_isolation_enabled": True}}
    )

    client = APIClient()
    client.force_authenticate(reader)
    assets = client.get("/api/assets/?limit=50")
    scans = client.get("/api/scans/?limit=50")
    assert assets.status_code == 200
    assert [item["id"] for item in assets.data["items"]] == [visible_asset.pk]
    assert scans.status_code == 200
    assert [item["id"] for item in scans.data["items"]] == [visible_scan.pk]
    repositories = client.get("/api/repositories/?limit=50")
    findings = client.get("/api/findings/?limit=50")
    assert [item["id"] for item in repositories.data["items"]] == [visible_repository.pk]
    assert [item["id"] for item in findings.data["items"]] == [visible_finding.pk]
    assert client.get(f"/api/assets/{visible_asset.pk}/sbom/").status_code == 200
    assert client.get(f"/api/assets/{hidden_asset.pk}/sbom/").status_code == 404

    web_client = Client()
    web_client.force_login(reader)
    preference = WebPreferences.objects.create(user=reader, language="en")
    for language in ("en", "es"):
        preference.language = language
        preference.save(update_fields=["language"])
        asset_page = web_client.get("/assets/")
        history_page = web_client.get("/history/")
        findings_page = web_client.get("/findings/")
        sbom_page = web_client.get("/sbom/", {"asset": visible_asset.pk})
        for response in (asset_page, history_page, findings_page, sbom_page):
            assert response.status_code == 200
            assert f'<html lang="{language}"' in response.content.decode()
        assert visible_asset.name in asset_page.content.decode()
        assert hidden_asset.name not in asset_page.content.decode()
        assert ("1 asset found." if language == "en" else "1 activo encontrado.") in (
            asset_page.content.decode()
        )
        assert f"/history/{visible_scan.pk}/" in history_page.content.decode()
        assert f"/history/{hidden_scan.pk}/" not in history_page.content.decode()
        assert f"/findings/{visible_finding.pk}/" in findings_page.content.decode()
        assert f"/findings/{hidden_finding.pk}/" not in findings_page.content.decode()
        assert visible_asset.name in sbom_page.content.decode()
        assert hidden_asset.name not in sbom_page.content.decode()

    from ciclosec.scans.reports import ReportError, build_report

    with pytest.raises(ReportError, match="Asset does not exist"):
        build_report(actor_id=reader.pk, asset_id=hidden_asset.pk)
    report = build_report(actor_id=reader.pk, asset_id=visible_asset.pk)
    assert [item.id for item in report.scans] == [visible_scan.pk]

    monkeypatch.setenv("CICLOSEC_MCP_READ_USERNAME", reader.username)
    monkeypatch.setenv("CICLOSEC_MCP_READ_PASSWORD", "project-reader-password")
    assert [item.id for item in mcp_server.list_assets().items] == [visible_asset.pk]
    assert [item.id for item in mcp_server.list_scan_history().items] == [visible_scan.pk]
    assert [item.id for item in mcp_server.list_findings().items] == [visible_finding.pk]
    assert mcp_server.list_sbom_components(visible_asset.pk).asset_id == visible_asset.pk
