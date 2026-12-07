"""HTTP and MCP report integration tests with synthetic local data."""

import asyncio
import base64
import io
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, close_old_connections, connection, connections, transaction
from django.test import Client
from django.utils import timezone
from mcp.client import ClientSession
from mcp.client._memory import InMemoryTransport
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import BlobResourceContents, CallToolResult, EmbeddedResource, TextResourceContents
from openpyxl import load_workbook
from pypdf import PdfReader

from ciclosec.assets.models import Asset, Project, ProjectMetricSnapshot
from ciclosec.common.config import CicloSecConfig
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import Finding
from ciclosec.inventory.models import SBOMDocument
from ciclosec.inventory.sbom import ingest_sbom
from ciclosec.mcp import server
from ciclosec.scans.models import PortObservation, ReportAuditEntry, ReportHistoryEntry, ScanRun
from ciclosec.scans.report_renderers import ReportFormat
from ciclosec.scans.reports import ScanReport


def fixture_scan() -> ScanRun:
    asset = Asset.objects.create(name="private asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="private source", status=ScanRun.Status.PARTIAL
    )
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="f" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
        severity="high",
        external_id="CVE-2025-1234",
        title="do-not-export",
        evidence={"secret": "do-not-export"},
        package_name="private-package",
        package_version="1.2.3",
    )
    return scan


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_evidence_opt_in_is_consistent_and_audited_across_channels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    user = get_user_model().objects.create_user(
        username="evidence-staff", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    scan = fixture_scan()
    finding = Finding.objects.get(scan_run=scan)
    finding.evidence = {
        "correlation": {
            "evidence": [
                {
                    "provider": "osv",
                    "source_status": "current",
                    "package_matches": True,
                    "version_result": False,
                    "scope_incomplete": False,
                    "raw": "do-not-export",
                }
            ]
        }
    }
    finding.save(update_fields=["evidence"])
    client = Client()
    client.force_login(user)
    params = {"scan_id": scan.pk, "format": "json", "include_evidence": "true"}
    without_evidence = client.get("/api/reports/", {"scan_id": scan.pk, "format": "json"})
    assert without_evidence.json()["findings"][0]["correlation_evidence"] == []
    api = client.get("/api/reports/", params)
    web = client.get("/reports/render/", params)
    assert api.status_code == web.status_code == 200
    assert api.json() == web.json()
    assert api.json()["findings"][0]["correlation_evidence"][0]["provider"] == "osv"
    assert b"do-not-export" not in api.content

    async def request() -> CallToolResult:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as mcp:
                await mcp.initialize()
                return await mcp.call_tool(
                    "generate_report",
                    {
                        "scan_id": scan.pk,
                        "format": "json",
                        "include_evidence": True,
                    },
                )

    result = asyncio.run(request())
    assert not result.is_error and result.structured_content == api.json()
    assert ReportAuditEntry.objects.latest("id").include_evidence
    assert ReportHistoryEntry.objects.filter(actor=user, include_evidence=True).count() == 3
    history = client.get("/api/report-history/").json()
    assert sum(item["include_evidence"] for item in history["items"]) == 3
    page = client.get("/reports/")
    query = page.context["report_rows"][0]["regenerate_query"]
    regenerated = client.get(f"/reports/render/?{query}")
    assert regenerated.json() == api.json()
    assert ReportHistoryEntry.objects.latest("id").include_evidence


@pytest.mark.django_db
def test_license_evidence_is_an_explicit_report_option_and_regenerates() -> None:
    user = get_user_model().objects.create_user(username="license-report-reader")
    scan = fixture_scan()
    fixture = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    payload["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)

    client = Client()
    client.force_login(user)
    response = client.get(
        "/api/reports/",
        {"scan_id": scan.pk, "format": "json", "include_licenses": "true"},
    )
    assert response.status_code == 200
    report = response.json()
    assert report["license_declarations"][0]["normalized_expression"] == "MIT"
    assert "no es una conclusión jurídica" in report["license_assessment_notice"]
    history_entry = ReportHistoryEntry.objects.latest("id")
    assert history_entry.include_licenses

    page = client.get("/reports/")
    query = page.context["report_rows"][0]["regenerate_query"]
    assert "include_licenses=on" in query
    regenerated = client.get(f"/reports/render/?{query}")
    assert regenerated.status_code == 200
    assert regenerated.json() == report


@pytest.mark.django_db
def test_http_report_permissions_filters_and_formats() -> None:
    scan = fixture_scan()
    user = get_user_model().objects.create_user(username="reader", password="test")
    client = Client()
    assert client.get("/api/reports/", {"scan_id": scan.pk, "format": "json"}).status_code in {
        401,
        403,
    }
    assert client.get("/reports/").status_code == 302
    client.force_login(user)
    assert client.get("/reports/", {"scan_id": scan.pk}).status_code == 200
    assert b"Generar informe" in client.get(f"/history/{scan.pk}/").content
    json_result = client.get("/api/reports/", {"scan_id": scan.pk, "format": "json"})
    assert json_result.status_code == 200
    report = json.loads(json_result.content)
    assert report["scope"]["scan_id"] == scan.pk
    assert report["findings"][0]["advisory_id"] == "CVE-2025-1234"
    assert b"do-not-export" not in json_result.content
    assert b"private-package" not in json_result.content
    assert "no-store" in json_result["Cache-Control"]
    for format in ("html", "pdf", "json", "csv", "xlsx", "markdown", "sarif"):
        api = client.get("/api/reports/", {"asset_id": scan.asset_id, "format": format})
        web = client.get("/reports/render/", {"asset_id": scan.asset_id, "format": format})
        assert api.status_code == web.status_code == 200
        assert api["Content-Type"] == web["Content-Type"]
        if format not in ("pdf", "xlsx"):
            assert api.content == web.content
        assert b"do-not-export" not in api.content
    html = client.get(
        "/api/reports/",
        {
            "scan_id": scan.pk,
            "format": "html",
            "include_packages": "true",
        },
    )
    assert b"private-package" in html.content
    web = client.get(
        "/reports/render/",
        {
            "scan_id": scan.pk,
            "format": "html",
            "include_packages": "on",
        },
    )
    assert web.content == html.content
    assert "sha256-" in html["Content-Security-Policy"]
    assert "sandbox" in html["Content-Security-Policy"]
    assert "'unsafe-inline'" not in html["Content-Security-Policy"]
    assert (
        client.get(
            "/api/reports/",
            {
                "scan_id": scan.pk,
                "format": "json",
                "include_packages": "true",
            },
        ).status_code
        == 400
    )
    for params in (
        {"format": "json"},
        {"scan_id": scan.pk, "asset_id": scan.asset_id, "format": "json"},
        {"asset_id": scan.asset_id, "start": "2026-01-01", "format": "json"},
        {"scan_id": scan.pk, "format": "unknown"},
        {"scan_id": 2**65, "format": "json"},
        {"scan_id": scan.pk, "format": "json", "path": "unregistered"},
    ):
        assert client.get("/api/reports/", params).status_code == 400
        assert client.get("/reports/render/", params).status_code == 400
    assert client.get(f"/api/reports/?scan_id={scan.pk}&format=json&format=csv").status_code == 400


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_ip_report_agrees_across_http_dashboard_and_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    user = get_user_model().objects.create_user(
        username="ip-report-staff", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "ip-report-staff")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    asset = Asset.objects.create(name="ip", kind=Asset.Kind.IP_ADDRESS)
    scan = ScanRun.objects.create(asset=asset, scanner_name="tcp-inventory", status="partial")
    PortObservation.objects.create(
        scan_run=scan,
        port=443,
        state="open",
        service="https",
        product="test-product",
        version="1.2",
        detection="probed",
    )
    client = Client()
    client.force_login(user)
    params = {"scan_id": scan.pk, "format": "json"}
    api = client.get("/api/reports/", params)
    dashboard = client.get("/reports/render/", params)
    assert api.status_code == dashboard.status_code == 200
    assert api.json() == dashboard.json()

    async def exercise() -> CallToolResult:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as mcp:
                await mcp.initialize()
                return await mcp.call_tool("generate_report", params)

    result = asyncio.run(exercise())
    assert not result.is_error
    assert result.structured_content == api.json()
    assert result.structured_content["ports"][0]["product"] == "test-product"
    assert result.structured_content["findings"] == []


@pytest.mark.django_db
def test_report_history_privacy_delete_and_regeneration() -> None:
    scan = fixture_scan()
    reader = get_user_model().objects.create_user(username="history-reader")
    other = get_user_model().objects.create_user(username="history-other", is_staff=True)
    admin = get_user_model().objects.create_superuser(username="history-admin", password="test")
    client = Client(enforce_csrf_checks=True)
    client.force_login(reader)
    assert client.get("/api/reports/", {"scan_id": scan.pk, "format": "json"}).status_code == 200
    entry = ReportHistoryEntry.objects.get()
    assert entry.actor == reader and entry.channel == "api"
    assert client.head("/api/reports/", {"scan_id": scan.pk, "format": "json"}).status_code == 200
    assert ReportHistoryEntry.objects.count() == 1
    page = client.get("/reports/")
    token = page.cookies["csrftoken"].value
    assert f"#{scan.pk}".encode() in page.content
    assert b'type="datetime-local"' in page.content
    assert b"<select" in page.content
    assert client.post(f"/reports/{entry.pk}/delete/").status_code == 403

    client.force_login(other)
    other_page = client.get("/reports/")
    assert not other_page.context["report_rows"]
    token = other_page.cookies["csrftoken"].value
    assert (
        client.post(f"/reports/{entry.pk}/delete/", {"csrfmiddlewaretoken": token}).status_code
        == 404
    )

    client.force_login(admin)
    page = client.get("/reports/")
    assert f"#{scan.pk}".encode() in page.content
    query = page.context["report_rows"][0]["regenerate_query"]
    assert client.get(f"/reports/render/?{query}").status_code == 200
    assert ReportHistoryEntry.objects.filter(actor=admin, channel="dashboard").count() == 1
    token = page.cookies["csrftoken"].value
    assert (
        client.post(f"/reports/{entry.pk}/delete/", {"csrfmiddlewaretoken": token}).status_code
        == 302
    )
    assert not ReportHistoryEntry.objects.filter(pk=entry.pk).exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_project_metric_trends_are_opt_in_and_consistent_across_report_channels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    user = get_user_model().objects.create_superuser(
        username="project-metrics-report-admin",
        password="test-password",
    )
    project = Project.objects.create(name="Project metrics report")
    scan = fixture_scan()
    Asset.objects.filter(pk=scan.asset_id).update(project=project)
    now = timezone.now()
    base_metrics = {
        "components": {"occurrences": 4, "unique_components": 3},
        "vulnerabilities": {"total": 2, "affected_status": {"confirmed": 2}},
        "risk": {"assessments": 2, "levels": {"high": 2}, "mean_score": 70.0},
        "policy_violations": {"total": 1, "states": {"triggered": 1}},
    }
    coverage = {
        "basis": "latest_scan_per_enabled_project_asset",
        "enabled_assets": 1,
        "included_assets": 1,
        "succeeded_assets": 1,
        "partial_assets": 0,
        "unavailable_assets": 0,
        "latest_scan_status_counts": {"succeeded": 1},
        "complete": True,
    }
    ProjectMetricSnapshot.objects.create(
        project=project,
        captured_by=user,
        captured_at=now - timedelta(days=1),
        source_fingerprint="a" * 64,
        coverage=coverage,
        metrics=base_metrics,
    )
    ProjectMetricSnapshot.objects.create(
        project=project,
        captured_by=user,
        captured_at=now,
        source_fingerprint="b" * 64,
        coverage=coverage,
        metrics={
            **base_metrics,
            "vulnerabilities": {"total": 1, "affected_status": {"confirmed": 1}},
        },
    )

    client = Client()
    client.force_login(user)
    base_query = {"scan_id": scan.pk, "format": "json"}
    without_trend = client.get("/api/reports/", base_query)
    assert without_trend.status_code == 200
    assert without_trend.json()["project_metric_trend"] is None
    assert not ReportHistoryEntry.objects.latest("id").include_project_metrics

    query = {**base_query, "include_project_metrics": "true"}
    api_json = client.get("/api/reports/", query)
    web_json = client.get("/reports/render/", query)
    assert api_json.status_code == web_json.status_code == 200
    assert api_json.json() == web_json.json()
    trend = api_json.json()["project_metric_trend"]
    assert api_json.json()["schema_version"] == "1.5"
    assert trend["latest"]["metrics"]["vulnerabilities"]["total"] == 1
    assert trend["delta"]["vulnerabilities"]["total"] == -1

    for report_format in ("html", "pdf", "csv", "xlsx", "markdown", "sarif"):
        response = client.get(
            "/api/reports/",
            {"scan_id": scan.pk, "format": report_format, "include_project_metrics": "true"},
        )
        assert response.status_code == 200
        if report_format == "html":
            assert b"Tendencia del proyecto" in response.content
        elif report_format == "pdf":
            assert (
                "Tendencia del proyecto"
                in PdfReader(io.BytesIO(response.content)).pages[0].extract_text()
            )
        elif report_format in {"csv", "markdown"}:
            assert (
                b"project_metric" in response.content
                or b"Tendencia del proyecto" in response.content
            )
        elif report_format == "xlsx":
            sheet = load_workbook(io.BytesIO(response.content), read_only=True)["Report"]
            assert any(row[0] == "project_metric" for row in sheet.iter_rows(values_only=True))
        else:
            sarif = json.loads(response.content)
            assert (
                sarif["runs"][0]["properties"]["project_metric_trend"]["delta"]["vulnerabilities"][
                    "total"
                ]
                == -1
            )

    history_page = client.get("/reports/")
    history_query = next(
        row["regenerate_query"]
        for row in history_page.context["report_rows"]
        if row["entry"].include_project_metrics and row["entry"].format == "json"
    )
    assert "include_project_metrics=on" in history_query
    assert client.get(f"/reports/render/?{history_query}").json() == api_json.json()
    assert client.get("/api/report-history/").json()["items"][0]["include_project_metrics"]

    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")

    async def generate_mcp_report() -> None:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as mcp:
                await mcp.initialize()
                result = await mcp.call_tool(
                    "generate_report",
                    {
                        "scan_id": scan.pk,
                        "format": "json",
                        "include_project_metrics": True,
                    },
                )
                assert not result.is_error
                assert (
                    result.structured_content["project_metric_trend"]["delta"]["vulnerabilities"][
                        "total"
                    ]
                    == -1
                )

    asyncio.run(generate_mcp_report())
    assert ReportAuditEntry.objects.latest("id").include_project_metrics
    assert ReportHistoryEntry.objects.latest("id").include_project_metrics


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_report_history_api_and_mcp_enforce_ownership_and_confirmation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.contrib.admin.models import DELETION, LogEntry
    from rest_framework.test import APIClient

    scan = fixture_scan()
    owner = get_user_model().objects.create_user(
        username="history-api-owner", password="strong-password-123", is_staff=True
    )
    other = get_user_model().objects.create_user(username="history-api-other", is_staff=True)
    api = APIClient()
    api.force_authenticate(owner)
    assert api.get("/api/reports/", {"scan_id": scan.pk, "format": "json"}).status_code == 200
    entry = ReportHistoryEntry.objects.get()
    api.force_authenticate(other)
    assert api.get("/api/report-history/").data["total"] == 0
    assert (
        api.delete(f"/api/report-history/{entry.pk}/", {"confirm": True}, format="json").status_code
        == 404
    )
    api.force_authenticate(owner)
    assert api.get("/api/report-history/").data["items"][0]["id"] == entry.pk
    assert api.delete(f"/api/report-history/{entry.pk}/").status_code == 400
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", True)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", owner.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "strong-password-123")
    assert server.list_report_history().items[0].id == entry.pk
    with pytest.raises(ToolError, match="confirmation"):
        server.delete_report_history(entry.pk, False)
    assert server.delete_report_history(entry.pk, True) == {"deleted": True}
    assert not ReportHistoryEntry.objects.filter(pk=entry.pk).exists()
    assert LogEntry.objects.filter(action_flag=DELETION, object_id=str(entry.pk)).exists()


@pytest.mark.django_db
def test_report_local_dates_and_storage_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    scan = fixture_scan()
    client = Client()
    client.force_login(get_user_model().objects.create_user(username="date-reader"))
    with timezone.override("Europe/Madrid"):
        params = {"asset_id": scan.asset_id, "format": "json", "start": "2026-01-01T10:00"}
        assert client.get("/reports/render/", params).status_code == 200
        original = ReportHistoryEntry.objects.get()
        assert original.start.isoformat().startswith("2026-01-01T09:00")
        page = client.get("/reports/")
        query = page.context["report_rows"][0]["regenerate_query"]
        assert client.get(f"/reports/render/?{query}").status_code == 200
        assert ReportHistoryEntry.objects.latest("id").start == original.start
        for date in ("2026-03-29T02:30", "2026-10-25T02:30"):
            assert client.get("/reports/render/", {**params, "start": date}).status_code == 400
        assert client.get("/api/reports/", params).status_code == 400

    def fail(*args: object, **kwargs: object) -> None:
        raise DatabaseError("test storage failure")

    monkeypatch.setattr("ciclosec.scans.report_http.record_report_history", fail)
    assert client.get("/reports/render/", {"scan_id": scan.pk, "format": "json"}).status_code == 503
    assert client.get("/api/reports/", {"scan_id": scan.pk, "format": "json"}).status_code == 503
    assert ReportHistoryEntry.objects.count() == 2


@pytest.mark.django_db
def test_existing_mcp_audit_imports_metadata() -> None:
    user = get_user_model().objects.create_user(username="legacy-mcp")
    audit = ReportAuditEntry.objects.create(
        actor=user, asset_id_value=42, scan_id_value=17, format="pdf", include_packages=True
    )
    migration = import_module("ciclosec.scans.migrations.0006_reporthistoryentry")
    from django.apps import apps

    migration.import_mcp_history(apps, SimpleNamespace(connection=connection))
    entry = ReportHistoryEntry.objects.get()
    assert entry.actor == user
    assert (entry.asset_id_value, entry.scan_id_value, entry.format, entry.include_packages) == (
        42,
        17,
        "pdf",
        True,
    )
    assert entry.channel == "mcp" and entry.created_at == audit.created_at


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_official_client_embeds_all_formats_and_audits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    user = get_user_model().objects.create_user(
        username="report-staff", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "report-staff")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    scan = fixture_scan()

    async def exercise() -> dict:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                return {
                    format: await client.call_tool(
                        "generate_report", {"scan_id": scan.pk, "format": format}
                    )
                    for format in ("html", "pdf", "json", "csv", "xlsx", "markdown", "sarif")
                }

    results = asyncio.run(exercise())
    for format, result in results.items():
        assert not result.is_error, str(result)
        assert result.structured_content["scope"]["scan_id"] == scan.pk
        assert result.structured_content["findings"][0]["advisory_id"] == "CVE-2025-1234"
        resource = result.content[0]
        assert isinstance(resource, EmbeddedResource)
        assert resource.resource.uri.startswith("urn:ciclosec:report:")
        if format in {"pdf", "xlsx"}:
            assert isinstance(resource.resource, BlobResourceContents)
            data = base64.b64decode(resource.resource.blob, validate=True)
            if format == "pdf":
                assert PdfReader(io.BytesIO(data)).pages
            else:
                assert load_workbook(io.BytesIO(data)).active.cell(4, 2).value
        else:
            assert isinstance(resource.resource, TextResourceContents)
            assert "do-not-export" not in resource.resource.text
    audit = ReportAuditEntry.objects.order_by("id")
    assert audit.count() == 7
    assert ReportHistoryEntry.objects.filter(actor=user, channel="mcp").count() == 7
    assert set(audit.values_list("format", flat=True)) == set(results)
    assert all(row.actor_id == user.pk and row.scan_id_value == scan.pk for row in audit)

    async def detailed_request() -> CallToolResult:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                return await client.call_tool(
                    "generate_report",
                    {
                        "scan_id": scan.pk,
                        "format": "html",
                        "include_packages": True,
                    },
                )

    result = asyncio.run(detailed_request())
    assert not result.is_error
    assert "private-package" not in json.dumps(result.structured_content)
    resource = result.content[0]
    assert isinstance(resource, EmbeddedResource)
    assert isinstance(resource.resource, TextResourceContents)
    assert "private-package" in resource.resource.text
    assert ReportAuditEntry.objects.latest("id").include_packages


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_api_and_mcp_results_and_detailed_reports_agree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    user = get_user_model().objects.create_user(
        username="report-comparison", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "report-comparison")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    scan = fixture_scan()
    finding = Finding.objects.get(scan_run=scan)
    finding.affected_status = Finding.AffectedStatus.POTENTIAL
    finding.save(update_fields=["affected_status"])
    fixture_scan()

    client = Client()
    client.force_login(user)
    api_scans = client.get("/api/scans/", {"asset": scan.asset_id, "limit": 1}).json()
    api_findings = client.get(
        "/api/findings/",
        {
            "asset": scan.asset_id,
            "affected_status": "potential",
            "limit": 1,
        },
    ).json()
    params = {"scan_id": scan.pk, "affected_status": "potential"}
    report_response = client.get("/api/reports/", {**params, "format": "json"})
    assert report_response.status_code == 200
    expected_report = report_response.json()
    api_files = {
        format: client.get(
            "/api/reports/",
            {
                **params,
                "format": format,
                "include_packages": "true",
            },
        )
        for format in ("html", "pdf", "markdown", "xlsx")
    }
    assert all(response.status_code == 200 for response in api_files.values())

    async def exercise() -> dict:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as mcp:
                await mcp.initialize()
                results = {
                    "scans": await mcp.call_tool(
                        "list_scan_history", {"asset_id": scan.asset_id, "limit": 1}
                    ),
                    "findings": await mcp.call_tool(
                        "list_findings",
                        {
                            "asset_id": scan.asset_id,
                            "affected_status": "potential",
                            "limit": 1,
                        },
                    ),
                }
                for format in api_files:
                    results[format] = await mcp.call_tool(
                        "generate_report",
                        {
                            **params,
                            "format": format,
                            "include_packages": True,
                        },
                    )
                return results

    results = asyncio.run(exercise())
    assert all(not result.is_error for result in results.values())
    history = results["scans"].structured_content
    findings = results["findings"].structured_content
    assert history["total"] == api_scans["total"] == 1
    assert history["items"][0]["id"] == api_scans["items"][0]["id"] == scan.pk
    assert history["items"][0]["status"] == api_scans["items"][0]["status"] == "partial"
    assert findings["total"] == api_findings["total"] == 1
    for field in ("id", "kind", "source", "severity", "affected_status", "package_name"):
        assert findings["items"][0][field] == api_findings["items"][0][field]
    assert expected_report["findings"][0]["id"] == finding.pk

    for format, response in api_files.items():
        result = results[format]
        assert result.structured_content == expected_report
        assert "private-package" not in json.dumps(result.structured_content)
        resource = result.content[0]
        assert isinstance(resource, EmbeddedResource)
        if format in {"pdf", "xlsx"}:
            assert isinstance(resource.resource, BlobResourceContents)
            content = base64.b64decode(resource.resource.blob, validate=True)
        else:
            assert isinstance(resource.resource, TextResourceContents)
            content = resource.resource.text.encode()
            assert content == response.content
        for document in (response.content, content):
            if format == "pdf":
                text = "".join(
                    page.extract_text() for page in PdfReader(io.BytesIO(document)).pages
                )
                assert "private-package" in text
                assert "do-not-export" not in text
            elif format == "xlsx":
                sheet = load_workbook(io.BytesIO(document)).active
                assert sheet.cell(4, 20).value == "private-package"
            else:
                assert b"private-package" in document
                assert b"do-not-export" not in document
    assert (
        ReportAuditEntry.objects.filter(scan_id_value=scan.pk, include_packages=True).count() == 4
    )


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_report_denies_disabled_wrong_credentials_and_revocation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    user = get_user_model().objects.create_user(
        username="report-staff", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "report-staff")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    scan = fixture_scan()

    async def request() -> CallToolResult:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                return await client.call_tool(
                    "generate_report", {"scan_id": scan.pk, "format": "json"}
                )

    assert asyncio.run(request()).is_error
    config.mcp.allow_report_generation = True
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "wrong")
    assert asyncio.run(request()).is_error
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    user.is_staff = False
    user.save(update_fields=["is_staff"])
    assert asyncio.run(request()).is_error
    user.is_staff = True
    user.save(update_fields=["is_staff"])
    original = server.render_report

    def revoke(report: ScanReport, format: ReportFormat) -> bytes:
        data = original(report, format)
        ConfigurationState.objects.filter(pk=1).update(
            overrides={"mcp.allow_report_generation": False}
        )
        return data

    monkeypatch.setattr(server, "render_report", revoke)
    response = asyncio.run(request())
    assert response.is_error
    assert response.structured_content is None
    assert not ReportAuditEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_report_fails_closed_when_audit_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="report-audit-failure", is_staff=True)
    monkeypatch.setattr(server, "_report_operator", lambda: actor)
    scan = fixture_scan()

    def fail(**kwargs: object) -> None:
        raise DatabaseError("sensitive database failure")

    monkeypatch.setattr(ReportAuditEntry.objects, "create", fail)
    with pytest.raises(ToolError, match="unavailable") as error:
        server.generate_report(format="json", scan_id=scan.pk)
    assert "sensitive" not in str(error.value)
    assert not ReportAuditEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_report_history_failure_rolls_back_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="history-failure", is_staff=True)
    monkeypatch.setattr(server, "_report_operator", lambda: actor)
    scan = fixture_scan()

    def fail(*args: object, **kwargs: object) -> None:
        raise DatabaseError("test storage failure")

    monkeypatch.setattr(server, "record_report_history", fail)
    with pytest.raises(ToolError, match="unavailable"):
        server.generate_report(format="json", scan_id=scan.pk)
    assert not ReportAuditEntry.objects.exists()
    assert not ReportHistoryEntry.objects.exists()


@pytest.mark.django_db
def test_report_audit_admin_is_superuser_read_only() -> None:
    staff = get_user_model().objects.create_user(username="staff", is_staff=True)
    admin = get_user_model().objects.create_superuser(username="admin", password="test")
    entry = ReportAuditEntry.objects.create(
        actor=staff, asset_id_value=7, scan_id_value=9, format="json"
    )
    client = Client()
    client.force_login(staff)
    assert client.get("/admin/scans/reportauditentry/").status_code == 302
    client.force_login(admin)
    assert client.get("/admin/scans/reportauditentry/").status_code == 200
    detail = f"/admin/scans/reportauditentry/{entry.pk}/change/"
    assert client.get(detail).status_code == 200
    assert client.post(detail, {"format": "pdf"}).status_code == 403
    assert client.post(f"/admin/scans/reportauditentry/{entry.pk}/delete/").status_code == 403
    entry.refresh_from_db()
    assert entry.format == "json"


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("revoked", ["staff", "permission", "server"])
def test_mcp_report_waits_for_concurrent_revocation(
    monkeypatch: pytest.MonkeyPatch, revoked: str
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent revocation requires PostgreSQL")
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_report_generation = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="report-concurrent", is_staff=True)
    monkeypatch.setattr(server, "_report_operator", lambda: actor)
    scan = fixture_scan()
    locked, attempted, release = threading.Event(), threading.Event(), threading.Event()
    table = (
        get_user_model()._meta.db_table if revoked == "staff" else ConfigurationState._meta.db_table
    )

    def revoke() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                if revoked == "staff":
                    user = get_user_model().objects.select_for_update().get(pk=actor.pk)
                    user.is_staff = False
                    user.save(update_fields=["is_staff"])
                else:
                    state = ConfigurationState.objects.select_for_update().get(pk=1)
                    key = "mcp.enabled" if revoked == "server" else "mcp.allow_report_generation"
                    state.overrides = {**state.overrides, key: False}
                    state.save(update_fields=["overrides"])
                locked.set()
                if not release.wait(15):
                    raise TimeoutError("Report did not reach authorization lock")
        finally:
            connections.close_all()

    def submit() -> None:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and table in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                with pytest.raises(ToolError, match="authorization"):
                    server.generate_report(format="json", scan_id=scan.pk)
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
        action.result(timeout=15)
    assert not ReportAuditEntry.objects.exists()
