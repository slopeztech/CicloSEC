"""MCP protocol and stdio integration tests using the official Python SDK."""

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from django.conf import settings
from django.utils import timezone
from mcp.client import ClientSession
from mcp.client._memory import InMemoryTransport
from mcp.client.stdio import StdioServerParameters, stdio_client

from ciclosec.intelligence.services import SourceFreshness
from ciclosec.mcp import server as mcp_server

PROJECT_ROOT = Path(__file__).parents[2]
READ_ONLY_TOOLS = {
    "list_assets",
    "get_web_target",
    "get_asset_coverage",
    "list_scan_history",
    "list_sbom_components",
    "list_sbom_services",
    "list_findings",
    "get_intelligence_freshness",
}


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_official_mcp_client_calls_read_only_tools_and_rejects_unsafe_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = timezone.now()
    asset_id = 42
    scan_id = 84

    def list_assets(
        *, limit: int, offset: int, kind: str | None, enabled: bool | None, search: str | None,
    ) -> dict[str, Any]:
        return {
            "total": 1,
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": asset_id,
                    "name": "mcp-protocol-repository",
                    "kind": "repository",
                    "environment": "test",
                    "exposure": "unknown",
                    "enabled": True,
                    "created_at": now,
                }
            ],
        }

    def get_asset_coverage() -> dict[str, Any]:
        return {
            "scope": "enabled_registered_assets",
            "total_registered": 1,
            "enabled_total": 1,
            "disabled_total": 0,
            "counts": {
                "current": 1,
                "partial": 0,
                "failed": 0,
                "in_progress": 0,
                "stale": 0,
                "never_scanned": 0,
                "source_changed": 0,
                "source_unknown": 0,
            },
            "freshness_windows_seconds": {"repository": 86400},
        }

    def list_scan_history(
        *, asset_id: int | None, limit: int, offset: int, status: str | None,
    ) -> dict[str, Any]:
        return {
            "total": 1,
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": scan_id,
                    "asset_id": asset_id,
                    "asset_name": "mcp-protocol-repository",
                    "scanner_name": "protocol-test",
                    "scanner_version": "1.0",
                    "status": "succeeded",
                    "started_at": now,
                    "finished_at": now,
                    "created_at": now,
                    "duration_seconds": 0.0,
                    "warning_count": 0,
                    "has_error": False,
                    "diagnostic_messages": [],
                    "dispatch_uncertain": False,
                    "cancellation_pending": False,
                }
            ],
        }

    def visible_assets(_actor_id: int | None, *, queryset=None):
        return SimpleNamespace(
            filter=lambda **kwargs: SimpleNamespace(
                exists=lambda: kwargs.get("pk") == asset_id
            )
        )

    def list_components(
        *,
        asset_id: int,
        scan_run_id: int | None,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        if asset_id == 2_147_483_647:
            raise ValueError("Asset does not exist")
        return {
            "asset_id": asset_id,
            "scan_run_id": scan_id if scan_run_id is None else scan_run_id,
            "sbom_format": "cyclonedx",
            "sbom_checksum_sha256": "b" * 64,
            "sbom_generated_at": now,
            "source_status": "matched",
            "total": 2,
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "component_id": 1,
                    "name": "Flask",
                    "ecosystem": "PyPI",
                    "component_type": "library",
                    "version": "3.0.0",
                    "relationship": "direct",
                    "scope": "required",
                },
                {
                    "component_id": 2,
                    "name": "Werkzeug",
                    "ecosystem": "PyPI",
                    "component_type": "library",
                    "version": "3.0.0",
                    "relationship": "transitive",
                    "scope": "required",
                },
            ],
        }

    def list_findings(
        *,
        asset_id: int | None,
        affected_status: str | None,
        limit: int,
        offset: int,
        source: str | None,
        search: str | None,
        scan_id: int | None,
        sort: str,
    ) -> dict[str, Any]:
        return {
            "total": 1,
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": 99,
                    "asset_id": asset_id,
                    "asset_name": "mcp-protocol-repository",
                    "scan_run_id": scan_id if scan_id is not None else 84,
                    "asset_source_status": "matched",
                    "vulnerability_id": 1,
                    "canonical_id": "CVE-2026-0099",
                    "source": "trivy",
                    "kind": "vulnerability",
                    "external_id": "CVE-2026-0099",
                    "aliases": [],
                    "package_name": "test-package",
                    "package_version": "1.0.0",
                    "severity": "HIGH",
                    "title": "Protocol test finding",
                    "source_path": "",
                    "line_number": None,
                    "affected_status": affected_status or "confirmed",
                    "confidence": "high",
                    "evaluated_at": now,
                    "correlation_evidence": [],
                    "risk_assessment": None,
                    "decision": None,
                    "decision_events": [],
                }
            ],
        }

    def get_source_freshness(provider: str) -> SourceFreshness:
        return SourceFreshness(
            provider=provider,
            status="unknown",
            last_attempt_at=None,
            last_success_at=None,
            source_updated_at=None,
            last_error="",
        )

    monkeypatch.setattr(mcp_server.asset_services, "list_assets", list_assets)
    monkeypatch.setattr(mcp_server.asset_services, "get_asset_coverage", get_asset_coverage)
    monkeypatch.setattr(
        mcp_server.WebTarget.objects,
        "filter",
        lambda **kwargs: SimpleNamespace(
            first=lambda: SimpleNamespace(
                host="github.com", scheme="https", port=443, path_scope="/", source_revision=0,
                is_verified=True, verified_at=now, verified_until=now, verified_method="dns",
            )
        ),
    )
    monkeypatch.setattr(mcp_server.scan_services, "list_scan_history", list_scan_history)
    monkeypatch.setattr(mcp_server.inventory_services, "list_asset_components", list_components)
    monkeypatch.setattr(mcp_server, "visible_assets", visible_assets)
    monkeypatch.setattr(
        mcp_server.inventory_services,
        "list_asset_services",
        lambda **_kwargs: {
            "asset_id": asset_id,
            "scan_run_id": scan_id,
            "sbom_document_id": 321,
            "sbom_format": "cyclonedx",
            "sbom_checksum_sha256": "a" * 64,
            "total": 1,
            "limit": 10,
            "offset": 0,
            "items": [{
                "id": 654,
                "bom_ref": "service-auth",
                "group": "platform",
                "name": "Authentication API",
                "version": "2.1",
                "description": "",
                "provider_name": "Example Provider",
                "provider_urls": [],
                "provider_url_count": 1,
                "authenticated": True,
                "x_trust_boundary": True,
                "endpoints": [],
                "endpoint_count": 1,
                "endpoints_redacted": True,
                "data_flows": [{
                    "flow": "inbound",
                    "classification": "PII",
                    "source_refs": ["pkg-flask"],
                    "destination_refs": ["service-auth"],
                }],
            }],
        },
    )
    monkeypatch.setattr(mcp_server.finding_services, "list_finding_summaries", list_findings)
    monkeypatch.setattr(mcp_server, "get_source_freshness", get_source_freshness)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", False)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", False)

    async def exercise_client() -> tuple[list[str], set[str], dict[str, Any], list[Any]]:
        async with InMemoryTransport(mcp_server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                tools = await client.list_tools()
                tool_names = {tool.name for tool in tools.tools}
                read_only_tool_names = {
                    tool.name
                    for tool in tools.tools
                    if tool.annotations is not None and tool.annotations.read_only_hint
                }
                responses = {
                    "list_assets": await client.call_tool("list_assets", {"limit": 1, "offset": 0}),
                    "get_asset_coverage": await client.call_tool("get_asset_coverage", {}),
                    "get_web_target": await client.call_tool(
                        "get_web_target", {"asset_id": asset_id}
                    ),
                    "list_scan_history": await client.call_tool(
                        "list_scan_history",
                        {"asset_id": asset_id, "limit": 10, "offset": 0},
                    ),
                    "list_sbom_components": await client.call_tool(
                        "list_sbom_components",
                        {"asset_id": asset_id, "limit": 10, "offset": 0},
                    ),
                    "list_sbom_services": await client.call_tool(
                        "list_sbom_services",
                        {"asset_id": asset_id, "limit": 10, "offset": 0},
                    ),
                    "list_findings": await client.call_tool(
                        "list_findings", {"asset_id": asset_id, "limit": 10, "offset": 0}
                    ),
                    "get_intelligence_freshness": await client.call_tool(
                        "get_intelligence_freshness", {}
                    ),
                }
                unsafe = [
                    await client.call_tool("list_assets", {"limit": 101}),
                    await client.call_tool("list_sbom_components", {"asset_id": 2_147_483_647}),
                    await client.call_tool("request_intelligence_sync", {"confirm": True}),
                    await client.call_tool(
                        "review_finding",
                        {
                            "finding_id": 2_147_483_647,
                            "status": "accepted_risk",
                            "reason": "Protocol test",
                            "confirm": True,
                        },
                    ),
                ]
                payloads = {
                    name: response.structured_content for name, response in responses.items()
                }
                return sorted(tool_names), read_only_tool_names, payloads, unsafe

    tool_names, read_only_tool_names, payloads, unsafe = asyncio.run(exercise_client())

    assert READ_ONLY_TOOLS <= set(tool_names)
    assert READ_ONLY_TOOLS <= read_only_tool_names
    assert "run_scan" in tool_names
    assert all(payloads[name] is not None for name in READ_ONLY_TOOLS), {
        name: payloads[name] for name in READ_ONLY_TOOLS if payloads[name] is None
    }
    assert payloads["list_assets"]["items"][0]["name"] == "mcp-protocol-repository"
    assert payloads["list_assets"]["limit"] == 1
    assert payloads["list_scan_history"]["items"][0]["id"] == scan_id
    assert payloads["list_sbom_components"]["total"] == 2
    assert payloads["list_sbom_services"]["items"][0]["endpoints_redacted"] is True
    assert payloads["list_findings"]["items"][0]["external_id"] == "CVE-2026-0099"
    assert payloads["get_intelligence_freshness"]["sources"]
    assert all(
        "coverage_basis" in source
        and "coverage_start_at" in source
        and "coverage_end_at" in source
        and "coverage_complete" in source
        for source in payloads["get_intelligence_freshness"]["sources"]
    )
    assert all(response.is_error for response in unsafe)


def test_stdio_entrypoint_is_discoverable_by_official_mcp_client(tmp_path: Path) -> None:
    example_config = PROJECT_ROOT / "config" / "ciclosec.yaml.example"
    config = yaml.safe_load(example_config.read_text(encoding="utf-8"))
    config["mcp"]["enabled"] = True
    config["mcp"]["allow_intelligence_sync"] = False
    config["mcp"]["allow_finding_decisions"] = False
    config["mcp"]["allow_run_scan"] = False
    config_path = tmp_path / "mcp-test.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    env = {
        "PYTHONPATH": str(PROJECT_ROOT / "src"),
        "CICLOSEC_CONFIG_PATH": str(config_path),
        "CICLOSEC_DJANGO_SECRET_KEY": "stdio-test-key-not-for-production",
        "CICLOSEC_DATABASE_URL": f"sqlite:///{(tmp_path / 'mcp.sqlite3').as_posix()}",
        "CICLOSEC_REDIS_URL": "redis://127.0.0.1:6379/0",
    }
    subprocess.run(
        [sys.executable, "manage.py", "migrate", "--noinput"],
        cwd=PROJECT_ROOT,
        env={**os.environ, **env},
        check=True,
        capture_output=True,
        text=True,
    )
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ciclosec.mcp.server"],
        cwd=PROJECT_ROOT,
        env=env,
    )

    async def discover_tools() -> tuple[set[str], bool]:
        async with stdio_client(parameters) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                result = await client.list_tools()
                denied = await client.call_tool("run_scan", {"asset_id": 1, "confirm": True})
                return {tool.name for tool in result.tools}, denied.is_error

    tools, denied = asyncio.run(discover_tools())
    assert READ_ONLY_TOOLS <= tools
    assert "run_scan" in tools
    assert denied


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_official_mcp_client_requests_and_reads_a_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.contrib.auth import get_user_model

    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    config.scanning.execution.max_queued_scans = 1
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    get_user_model().objects.create_user(
        username="protocol-scan", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "protocol-scan")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    asset = Asset.objects.create(name="protocol-fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="fixture")
    other = Asset.objects.create(name="protocol-other", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=other, owner="example", repository_name="other")
    disabled = Asset.objects.create(
        name="protocol-disabled", kind=Asset.Kind.REPOSITORY, enabled=False
    )
    sent: list[int] = []

    def dispatch(scan_id: int, _send: Any) -> bool:
        sent.append(scan_id)
        return True

    monkeypatch.setattr(mcp_server.scan_services, "dispatch_scan", dispatch)

    async def exercise() -> dict[str, Any]:
        async with InMemoryTransport(mcp_server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                return {
                    "invalid": await client.call_tool(
                        "run_scan", {"asset_id": asset.pk, "confirm": "true"}
                    ),
                    "disabled": await client.call_tool(
                        "run_scan", {"asset_id": disabled.pk, "confirm": True}
                    ),
                    "missing": await client.call_tool(
                        "run_scan", {"asset_id": 2_147_483_647, "confirm": True}
                    ),
                    "accepted": await client.call_tool(
                        "run_scan",
                        {
                            "asset_id": asset.pk,
                            "confirm": True,
                            "url": "https://example.invalid/unregistered",
                            "path": "unregistered/path",
                            "image": "unregistered:latest",
                        },
                    ),
                    "duplicate": await client.call_tool(
                        "run_scan", {"asset_id": asset.pk, "confirm": True}
                    ),
                    "full": await client.call_tool(
                        "run_scan", {"asset_id": other.pk, "confirm": True}
                    ),
                    "history": await client.call_tool(
                        "list_scan_history", {"asset_id": asset.pk}
                    ),
                }

    responses = asyncio.run(exercise())
    assert all(responses[name].is_error for name in ("invalid", "disabled", "missing"))
    accepted, duplicate = responses["accepted"], responses["duplicate"]
    history = responses["history"]
    assert not accepted.is_error
    assert accepted.structured_content == {
        "asset_id": asset.pk,
        "scan_id": sent[0],
        "status": "queued",
        "outcome": "accepted",
    }
    assert duplicate.structured_content["outcome"] == "duplicate"
    assert duplicate.structured_content["scan_id"] == sent[0]
    assert responses["full"].structured_content["outcome"] == "queue_full"
    assert responses["full"].structured_content["scan_id"] is None
    assert history.structured_content["items"][0]["id"] == sent[0]
    assert history.structured_content["items"][0]["status"] == "queued"
    assert history.structured_content["items"][0]["diagnostic_messages"] == []
    assert "test-password" not in str(accepted)


def test_stdio_mcp_scan_request_with_simulated_dispatch(tmp_path: Path) -> None:
    config = yaml.safe_load(
        (PROJECT_ROOT / "config" / "ciclosec.yaml.example").read_text(encoding="utf-8")
    )
    config["mcp"]["enabled"] = True
    config["mcp"]["allow_run_scan"] = True
    config["scanning"]["execution"]["allow_on_demand"] = True
    config["scanning"]["execution"]["allow_repository_scanners_with_network"] = True
    config_path = tmp_path / "mcp-scan.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    env = {
        "PYTHONPATH": str(PROJECT_ROOT / "src"),
        "CICLOSEC_CONFIG_PATH": str(config_path),
        "CICLOSEC_DJANGO_SECRET_KEY": "stdio-test-key-not-for-production",
        "CICLOSEC_DATABASE_URL": f"sqlite:///{(tmp_path / 'mcp-scan.sqlite3').as_posix()}",
        "CICLOSEC_REDIS_URL": "redis://127.0.0.1:6379/0",
        "CICLOSEC_MCP_ADMIN_USERNAME": "stdio-scan",
        "CICLOSEC_MCP_ADMIN_PASSWORD": "test-password",
    }
    test_env = {**os.environ, **env}
    subprocess.run(
        [sys.executable, "manage.py", "migrate", "--noinput"],
        cwd=PROJECT_ROOT,
        env=test_env,
        check=True,
        capture_output=True,
        text=True,
    )
    seed = (
        "from django.contrib.auth import get_user_model; "
        "from ciclosec.assets.models import Asset, Repository; "
        "get_user_model().objects.create_user("
        "username='stdio-scan', password='test-password', is_staff=True); "
        "asset = Asset.objects.create(name='fixture', kind='repository'); "
        "Repository.objects.create(asset=asset, owner='example', repository_name='fixture')"
    )
    subprocess.run(
        [sys.executable, "manage.py", "shell", "-c", seed],
        cwd=PROJECT_ROOT,
        env=test_env,
        check=True,
        capture_output=True,
        text=True,
    )
    server_code = (
        "from ciclosec.mcp.server import main; "
        "from ciclosec.scanners.tasks import scan_repository_task; "
        "scan_repository_task.delay = lambda scan_id: None; "
        "main()"
    )
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-c", server_code],
        cwd=PROJECT_ROOT,
        env=env,
    )

    async def exercise() -> tuple[Any, Any]:
        async with stdio_client(parameters) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                requested = await client.call_tool("run_scan", {"asset_id": 1, "confirm": True})
                history = await client.call_tool("list_scan_history", {"asset_id": 1})
                return requested, history

    requested, history = asyncio.run(exercise())
    assert not requested.is_error
    assert requested.structured_content == {
        "asset_id": 1,
        "scan_id": 1,
        "status": "queued",
        "outcome": "accepted",
    }
    assert history.structured_content["items"][0]["id"] == 1
    assert "test-password" not in str(requested)


def test_stdio_mcp_report_text_and_binary(tmp_path: Path) -> None:
    import base64
    import io

    from mcp.types import BlobResourceContents, EmbeddedResource, TextResourceContents
    from openpyxl import load_workbook

    config = yaml.safe_load(
        (PROJECT_ROOT / "config" / "ciclosec.yaml.example").read_text(encoding="utf-8")
    )
    config["mcp"]["enabled"] = True
    config["mcp"]["allow_report_generation"] = True
    config_path = tmp_path / "mcp-report.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    env = {
        "PYTHONPATH": str(PROJECT_ROOT / "src"),
        "CICLOSEC_CONFIG_PATH": str(config_path),
        "CICLOSEC_DJANGO_SECRET_KEY": "stdio-test-key-not-for-production",
        "CICLOSEC_DATABASE_URL": f"sqlite:///{(tmp_path / 'mcp-report.sqlite3').as_posix()}",
        "CICLOSEC_REDIS_URL": "redis://127.0.0.1:6379/0",
        "CICLOSEC_MCP_ADMIN_USERNAME": "stdio-report",
        "CICLOSEC_MCP_ADMIN_PASSWORD": "test-password",
    }
    test_env = {**os.environ, **env}
    subprocess.run(
        [sys.executable, "manage.py", "migrate", "--noinput"],
        cwd=PROJECT_ROOT, env=test_env, check=True, capture_output=True, text=True,
    )
    seed = (
        "from django.contrib.auth import get_user_model; "
        "from ciclosec.assets.models import Asset; "
        "from ciclosec.scans.models import ScanRun; "
        "get_user_model().objects.create_user("
        "username='stdio-report', password='test-password', is_staff=True); "
        "asset = Asset.objects.create(name='fixture', kind='repository'); "
        "ScanRun.objects.create(asset=asset, scanner_name='fixture', status='partial')"
    )
    subprocess.run(
        [sys.executable, "manage.py", "shell", "-c", seed],
        cwd=PROJECT_ROOT, env=test_env, check=True, capture_output=True, text=True,
    )
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "ciclosec.mcp.server"], cwd=PROJECT_ROOT, env=env,
    )

    async def exercise() -> tuple[Any, Any]:
        async with stdio_client(parameters) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                return (
                    await client.call_tool("generate_report", {"scan_id": 1, "format": "json"}),
                    await client.call_tool("generate_report", {"scan_id": 1, "format": "xlsx"}),
                )

    text, binary = asyncio.run(exercise())
    assert not text.is_error and not binary.is_error
    assert text.structured_content["scans"][0]["status"] == "partial"
    assert isinstance(text.content[0], EmbeddedResource)
    assert isinstance(text.content[0].resource, TextResourceContents)
    assert '"schema_version"' in text.content[0].resource.text
    assert isinstance(binary.content[0], EmbeddedResource)
    assert isinstance(binary.content[0].resource, BlobResourceContents)
    data = base64.b64decode(binary.content[0].resource.blob, validate=True)
    assert load_workbook(io.BytesIO(data)).active.cell(3, 5).value == "partial"
