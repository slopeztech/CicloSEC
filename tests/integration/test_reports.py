"""HTTP and MCP report integration tests with synthetic local data."""

import asyncio
import base64
import io
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, close_old_connections, connection, connections, transaction
from django.test import Client
from mcp.client import ClientSession
from mcp.client._memory import InMemoryTransport
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import BlobResourceContents, CallToolResult, EmbeddedResource, TextResourceContents
from openpyxl import load_workbook
from pypdf import PdfReader

from ciclosec.assets.models import Asset
from ciclosec.common.config import CicloSecConfig
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import Finding
from ciclosec.mcp import server
from ciclosec.scans.models import ReportAuditEntry, ScanRun
from ciclosec.scans.report_renderers import ReportFormat
from ciclosec.scans.reports import ScanReport


def fixture_scan() -> ScanRun:
    asset = Asset.objects.create(name="private asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="private source", status=ScanRun.Status.PARTIAL
    )
    Finding.objects.create(
        asset=asset, scan_run=scan, fingerprint="f" * 64, kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY, severity="high", external_id="CVE-2025-1234",
        title="do-not-export", evidence={"secret": "do-not-export"},
    )
    return scan


@pytest.mark.django_db
def test_http_report_permissions_filters_and_formats() -> None:
    scan = fixture_scan()
    user = get_user_model().objects.create_user(username="reader", password="test")
    client = Client()
    assert client.get("/api/reports/", {"scan_id": scan.pk, "format": "json"}).status_code in {
        401, 403,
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
    assert "no-store" in json_result["Cache-Control"]
    for format in ("html", "pdf", "json", "csv", "xlsx", "markdown", "sarif"):
        api = client.get("/api/reports/", {"asset_id": scan.asset_id, "format": format})
        web = client.get("/reports/render/", {"asset_id": scan.asset_id, "format": format})
        assert api.status_code == web.status_code == 200
        assert api["Content-Type"] == web["Content-Type"]
        if format not in ("pdf", "xlsx"):
            assert api.content == web.content
        assert b"do-not-export" not in api.content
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
    assert set(audit.values_list("format", flat=True)) == set(results)
    assert all(row.actor_id == user.pk and row.scan_id_value == scan.pk for row in audit)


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
        get_user_model()._meta.db_table
        if revoked == "staff"
        else ConfigurationState._meta.db_table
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
