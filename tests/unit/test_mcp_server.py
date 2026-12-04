"""MCP tool registration and read-only contract tests."""

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import DatabaseError
from mcp.server.mcpserver.exceptions import ToolError

from ciclosec.mcp import server as mcp_server

pytestmark = pytest.mark.usefixtures("configuration_state")


def test_registered_tools_separate_queries_from_intelligence_write() -> None:
    tools = asyncio.run(mcp_server.server.list_tools())
    tools_by_name = {tool.name: tool for tool in tools}

    assert set(tools_by_name) == {
        "list_assets",
        "get_asset_coverage",
        "list_scan_history",
        "list_sbom_components",
        "list_findings",
        "get_intelligence_freshness",
        "get_manual_intelligence_sync_status",
        "request_intelligence_sync",
        "review_finding",
        "run_scan",
        "generate_report",
    }
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is (
            tool.name not in {
                "request_intelligence_sync", "review_finding", "run_scan", "generate_report"
            }
        )
        if tool.name != "generate_report":
            assert tool.output_schema is not None
        else:
            assert tool.output_schema is None
    assert tools_by_name["request_intelligence_sync"].annotations.open_world_hint is True
    assert tools_by_name["run_scan"].annotations.open_world_hint is True


def test_main_requires_mcp_to_be_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", False)
    monkeypatch.setattr(
        mcp_server.server,
        "run",
        lambda **kwargs: pytest.fail("disabled MCP server must not run"),
    )

    with pytest.raises(SystemExit, match="MCP server is disabled"):
        mcp_server.main()


def test_main_uses_stdio_transport_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    transports: list[str] = []
    monkeypatch.setattr(
        mcp_server.server,
        "run",
        lambda *, transport: transports.append(transport),
    )

    mcp_server.main()

    assert transports == ["stdio"]


@pytest.mark.django_db
def test_mcp_intelligence_write_requires_enabled_authenticated_active_staff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = get_user_model().objects.create_user(
        username="mcp-admin", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "mcp-admin")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", False)
    with pytest.raises(PermissionError, match="disabled"):
        mcp_server._intelligence_operator()
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", True)
    assert mcp_server._intelligence_operator().pk == user.pk

    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "wrong")
    with pytest.raises(PermissionError, match="authentication failed"):
        mcp_server._intelligence_operator()
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    user.is_staff = False
    user.save(update_fields=["is_staff"])
    with pytest.raises(PermissionError, match="authentication failed"):
        mcp_server._intelligence_operator()
    user.is_staff = True
    user.is_active = False
    user.save(update_fields=["is_staff", "is_active"])
    with pytest.raises(PermissionError, match="authentication failed"):
        mcp_server._intelligence_operator()
    monkeypatch.delenv("CICLOSEC_MCP_ADMIN_PASSWORD")
    with pytest.raises(PermissionError, match="authentication is required"):
        mcp_server._intelligence_operator()


@pytest.mark.django_db
def test_mcp_intelligence_sync_requires_confirmation_and_uses_authenticated_staff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = get_user_model().objects.create_user(
        username="mcp-admin", password="test-password", is_staff=True
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", True)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "mcp-admin")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    calls = []

    def submit(
        *, actor: object, confirm: bool, channel: str, provider: str | None = None
    ) -> dict[str, object]:
        calls.append((actor, confirm, channel, provider))
        return {
            "providers": [
                {
                    "provider": "nvd",
                    "id": 1,
                    "task_id": "test-task",
                    "status": "queued",
                    "duplicate": False,
                    "error": None,
                }
            ]
        }

    monkeypatch.setattr(mcp_server, "request_manual_sync", submit)
    with pytest.raises(ValueError, match="confirmation"):
        mcp_server.request_intelligence_sync(confirm=False)
    assert calls == []
    result = mcp_server.request_intelligence_sync(confirm=True)
    assert calls == [(user, True, "mcp", None)]
    mcp_server.request_intelligence_sync(confirm=True, provider="osv")
    assert calls[-1] == (user, True, "mcp", "osv")
    assert result.providers[0].status == "queued"
    assert "test-password" not in result.model_dump_json()


@pytest.mark.django_db
def test_mcp_intelligence_sync_redacts_database_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    user = get_user_model().objects.create_user(username="mcp-admin", is_staff=True)
    monkeypatch.setattr(mcp_server, "_intelligence_operator", lambda: user)

    def fail(**kwargs: object) -> None:
        raise DatabaseError("internal-database-detail")

    monkeypatch.setattr(mcp_server, "request_manual_sync", fail)
    with pytest.raises(RuntimeError, match="inspect its status") as error:
        mcp_server.request_intelligence_sync(confirm=True)
    assert "internal-database-detail" not in str(error.value)


@pytest.mark.django_db
@pytest.mark.parametrize("operation", ["read", "write"])
def test_mcp_intelligence_sync_reports_revoked_authorization(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    actor = get_user_model().objects.create_user(username="revoked-sync", is_staff=True)
    monkeypatch.setattr(mcp_server, "_intelligence_operator", lambda: actor)

    def deny(**kwargs: object) -> None:
        raise PermissionDenied("Sensitive internal detail")

    if operation == "read":
        monkeypatch.setattr(mcp_server, "get_manual_sync_status", deny)
    else:
        monkeypatch.setattr(mcp_server, "request_manual_sync", deny)
    with pytest.raises(PermissionError, match="authorization was revoked") as error:
        if operation == "read":
            mcp_server.get_manual_intelligence_sync_status()
        else:
            mcp_server.request_intelligence_sync(confirm=True)
    assert "Sensitive internal detail" not in str(error.value)


@pytest.mark.django_db
def test_mcp_manual_status_rechecks_staff_for_superuser(monkeypatch: pytest.MonkeyPatch) -> None:
    actor = get_user_model().objects.create_user(
        username="mcp-revoked-staff", is_staff=True, is_superuser=True
    )
    monkeypatch.setattr(mcp_server, "_intelligence_operator", lambda: actor)
    get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)

    with pytest.raises(PermissionError, match="authorization was revoked"):
        mcp_server.get_manual_intelligence_sync_status()
    assert mcp_server.get_manual_sync_status(actor=actor)["providers"]


def test_mcp_protocol_rejects_non_boolean_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mcp_server,
        "_intelligence_operator",
        lambda: pytest.fail("invalid confirmation must not authorize or send a request"),
    )
    with pytest.raises(ToolError, match="valid boolean"):
        asyncio.run(mcp_server.server.call_tool("request_intelligence_sync", {"confirm": "true"}))


@pytest.mark.django_db
def test_mcp_finding_review_requires_opt_in_confirmation_and_staff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = get_user_model().objects.create_user(
        username="mcp-reviewer", password="test-password", is_staff=True
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", False)
    with pytest.raises(PermissionError, match="disabled"):
        mcp_server._finding_decision_operator()

    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", True)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "mcp-reviewer")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    calls = []

    class Decision:
        finding_id = 42
        status = "accepted_risk"
        assignee_id = None
        decided_by_id = user.pk
        reason = "Compensating controls"

    def submit(**kwargs: object) -> Decision:
        calls.append(kwargs)
        return Decision()

    monkeypatch.setattr(mcp_server.finding_services, "review_finding", submit)
    with pytest.raises(ValueError, match="confirmation"):
        mcp_server.review_finding(
            finding_id=42,
            status="accepted_risk",
            reason="Compensating controls",
            confirm=False,
        )
    assert calls == []

    result = mcp_server.review_finding(
        finding_id=42,
        status="accepted_risk",
        reason="Compensating controls",
        confirm=True,
    )
    assert calls[0]["finding_id"] == 42
    assert calls[0]["require_staff"] is True
    assert calls[0]["require_mcp_permission"] is True
    assert result.status == "accepted_risk"


@pytest.mark.django_db
def test_mcp_finding_review_reports_revoked_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    actor = get_user_model().objects.create_user(username="revoked-mcp", is_staff=True)
    monkeypatch.setattr(mcp_server, "_finding_decision_operator", lambda: actor)

    def deny(**kwargs: object) -> None:
        raise PermissionDenied("Sensitive internal detail")

    monkeypatch.setattr(mcp_server.finding_services, "review_finding", deny)
    with pytest.raises(PermissionError, match="authorization was revoked") as error:
        mcp_server.review_finding(
            finding_id=1, status="closed", reason="Synthetic review", confirm=True
        )
    assert "Sensitive internal detail" not in str(error.value)


@pytest.mark.django_db
def test_mcp_finding_review_rechecks_staff_for_superuser(monkeypatch: pytest.MonkeyPatch) -> None:
    from ciclosec.assets.models import Asset
    from ciclosec.findings.models import Finding, FindingDecisionEvent
    from ciclosec.scans.models import ScanRun

    actor = get_user_model().objects.create_user(
        username="revoked-review-staff", is_staff=True, is_superuser=True
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", True)
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    finding = Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.SECRET,
        fingerprint="a" * 64,
    )
    monkeypatch.setattr(mcp_server, "_finding_decision_operator", lambda: actor)
    get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)

    with pytest.raises(PermissionError, match="authorization was revoked"):
        mcp_server.review_finding(
            finding_id=finding.pk, status="closed", reason="Review", confirm=True
        )
    assert not FindingDecisionEvent.objects.filter(finding=finding).exists()
    decision = mcp_server.finding_services.review_finding(
        finding_id=finding.pk, status="closed", reason="Review", actor=actor
    )
    assert decision.status == "closed"


@pytest.mark.django_db(transaction=True)
def test_mcp_scan_requests_are_confirmed_audited_and_share_queue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.contrib.admin.models import LogEntry
    from django.db import connection

    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.scanners import tasks
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    config.scanning.execution.max_queued_scans = 1
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(
        username="scan-mcp", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "scan-mcp")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    asset = Asset.objects.create(name="private-asset", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="private")
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_repository_task, "delay", sent.append)

    with pytest.raises(ValueError, match="confirmation"):
        mcp_server.run_scan(asset_id=asset.pk, confirm=False)
    assert not ScanRun.objects.exists()
    result = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
    if connection.vendor == "postgresql":
        assert connection.connection is None
    assert result.outcome == "accepted"
    assert result.status == ScanRun.Status.QUEUED
    assert result.asset_id == asset.pk
    assert sent == [result.scan_id]
    audit = LogEntry.objects.get()
    assert audit.user_id == actor.pk
    assert audit.object_id == str(result.scan_id)
    assert audit.change_message == "Requested scan via MCP"
    assert "private" not in result.model_dump_json()
    duplicate = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
    assert duplicate.outcome == "duplicate"
    assert duplicate.scan_id == result.scan_id

    other = Asset.objects.create(name="other", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=other, owner="example", repository_name="other")
    full = mcp_server.run_scan(asset_id=other.pk, confirm=True)
    assert full.outcome == "queue_full"
    assert full.scan_id is None
    assert LogEntry.objects.count() == 1
    assert sent == [result.scan_id]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("first", ["MCP", "API"])
def test_mcp_and_api_share_active_scan_and_audit(
    monkeypatch: pytest.MonkeyPatch, first: str
) -> None:
    from django.contrib.admin.models import LogEntry
    from django.test import Client
    from rest_framework.test import APIClient

    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.scanners import tasks
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="shared-operator", is_staff=True)
    administrator = get_user_model().objects.create_superuser(
        username="shared-admin", password="test-password"
    )
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    asset = Asset.objects.create(name="private-asset", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="private")
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_repository_task, "delay", sent.append)
    api = APIClient()
    api.force_authenticate(actor)
    if first == "MCP":
        mcp_result = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
        api_response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
        assert mcp_result.outcome == "accepted"
        assert api_response.status_code == 409
        assert api_response.data["scan_id"] == mcp_result.scan_id
    else:
        api_response = api.post("/api/scans/", {"asset": asset.pk}, format="json")
        mcp_result = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
        assert api_response.status_code == 202
        assert mcp_result.outcome == "duplicate"
        assert mcp_result.scan_id == api_response.data["id"]
    scan = ScanRun.objects.get(asset=asset)
    assert sent == [scan.pk]
    audit = LogEntry.objects.get()
    assert audit.change_message == f"Requested scan via {first}"
    dashboard = Client()
    dashboard.force_login(administrator)
    listing = dashboard.get("/admin/admin/logentry/")
    assert listing.status_code == 200
    assert audit in listing.context["cl"].result_list
    assert "private" not in listing.content.decode()


@pytest.mark.django_db(transaction=True)
def test_mcp_scan_delivery_uncertainty_is_visible_and_redacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.scanners import tasks
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="uncertain-mcp", is_staff=True)
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")

    def fail(_scan_id: int) -> None:
        raise OSError("private-broker-sentinel")

    monkeypatch.setattr(tasks.scan_repository_task, "delay", fail)
    result = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
    assert result.outcome == "delivery_uncertain"
    assert result.status == ScanRun.Status.QUEUED
    assert "private-broker-sentinel" not in result.model_dump_json()
    assert ScanRun.objects.get(pk=result.scan_id).metadata["dispatch_uncertain"] is True


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("revoked", ["staff", "mcp", "server", "on_demand"])
def test_mcp_scan_rechecks_permissions_under_transaction(
    monkeypatch: pytest.MonkeyPatch, revoked: str
) -> None:
    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.common.models import ConfigurationState
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(
        username="revoked-scan", is_staff=True, is_superuser=True
    )
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    if revoked == "staff":
        get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)
    else:
        keys = {
            "mcp": "mcp.allow_run_scan",
            "server": "mcp.enabled",
            "on_demand": "scanning.execution.allow_on_demand",
        }
        key = keys[revoked]
        ConfigurationState.objects.filter(pk=1).update(overrides={key: False})
    with pytest.raises(PermissionError):
        mcp_server.run_scan(asset_id=asset.pk, confirm=True)
    assert not ScanRun.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_mcp_scan_rejects_disabled_or_unregistered_asset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.models import Asset
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="scan-operator", is_staff=True)
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    asset = Asset.objects.create(name="disabled", kind=Asset.Kind.REPOSITORY, enabled=False)
    for asset_id in (asset.pk, asset.pk + 100):
        with pytest.raises(ValueError, match="asset"):
            mcp_server.run_scan(asset_id=asset_id, confirm=True)
    assert not ScanRun.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("allowlisted", [False, True])
def test_mcp_scan_enforces_registered_image_allowlist(
    monkeypatch: pytest.MonkeyPatch, allowlisted: bool
) -> None:
    from ciclosec.assets.models import Asset, ContainerImage
    from ciclosec.common.config import CicloSecConfig, DockerImageConfig
    from ciclosec.scanners import tasks
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.docker.enabled = True
    config.docker.allow_local_daemon = True
    if allowlisted:
        config.docker.images = [DockerImageConfig(reference="fixture:local")]
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="image-operator", is_staff=True)
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    asset = Asset.objects.create(name="fixture-image", kind=Asset.Kind.CONTAINER_IMAGE)
    ContainerImage.objects.create(asset=asset, image_reference="fixture:local")
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_container_image_task, "delay", sent.append)

    if allowlisted:
        result = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
        assert result.outcome == "accepted"
        assert sent == [result.scan_id]
    else:
        with pytest.raises(ValueError, match="allowlisted"):
            mcp_server.run_scan(asset_id=asset.pk, confirm=True)
        assert not ScanRun.objects.exists()
        assert sent == []


@pytest.mark.django_db
def test_mcp_scan_operator_requires_opt_in_and_active_staff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.common.config import CicloSecConfig

    config = CicloSecConfig()
    config.mcp.enabled = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(
        username="scan-staff", password="test-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "scan-staff")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    with pytest.raises(PermissionError, match="disabled"):
        mcp_server._scan_operator()
    config.mcp.allow_run_scan = True
    assert mcp_server._scan_operator().pk == actor.pk
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "wrong")
    with pytest.raises(PermissionError, match="authentication failed"):
        mcp_server._scan_operator()
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")
    actor.is_staff = False
    actor.is_superuser = True
    actor.save(update_fields=["is_staff", "is_superuser"])
    with pytest.raises(PermissionError, match="authentication failed"):
        mcp_server._scan_operator()
    actor.is_staff = True
    actor.is_active = False
    actor.save(update_fields=["is_staff", "is_active"])
    with pytest.raises(PermissionError, match="authentication failed"):
        mcp_server._scan_operator()
    monkeypatch.delenv("CICLOSEC_MCP_ADMIN_PASSWORD")
    with pytest.raises(PermissionError, match="authentication is required"):
        mcp_server._scan_operator()


@pytest.mark.django_db
def test_mcp_scan_redacts_authentication_database_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from ciclosec.common.config import CicloSecConfig

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "test-user")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "test-password")

    def fail_authentication(**_kwargs: object) -> None:
        raise DatabaseError("private-authentication-sentinel")

    monkeypatch.setattr(mcp_server, "authenticate", fail_authentication)
    with pytest.raises(RuntimeError, match="inspect scan history") as error:
        mcp_server.run_scan(asset_id=1, confirm=True)
    assert "private-authentication-sentinel" not in str(error.value)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("audit_failure", [False, True])
def test_mcp_scan_reservation_follows_transaction_and_audit(
    monkeypatch: pytest.MonkeyPatch, audit_failure: bool
) -> None:
    from django.contrib.admin.models import LogEntry
    from django.db import transaction

    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.scanners import tasks
    from ciclosec.scans.models import ScanRun

    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="atomic-mcp", is_staff=True)
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_repository_task, "delay", sent.append)

    if audit_failure:
        def fail_audit(**_kwargs: object) -> None:
            raise DatabaseError("private audit detail")

        monkeypatch.setattr(LogEntry.objects, "create", fail_audit)
        with pytest.raises(RuntimeError, match="inspect scan history") as error:
            mcp_server.run_scan(asset_id=asset.pk, confirm=True)
        assert "private audit detail" not in str(error.value)
    else:
        with transaction.atomic():
            result = mcp_server.run_scan(asset_id=asset.pk, confirm=True)
            assert result.outcome == "dispatch_pending"
            assert sent == []
            assert ScanRun.objects.filter(pk=result.scan_id).exists()
            transaction.set_rollback(True)
    assert not ScanRun.objects.exists()
    assert not LogEntry.objects.exists()
    assert sent == []


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("revoked", ["staff", "mcp", "server", "on_demand"])
def test_mcp_scan_waits_for_concurrent_revocation(
    monkeypatch: pytest.MonkeyPatch, revoked: str
) -> None:
    from django.contrib.admin.models import LogEntry
    from django.db import close_old_connections, connection, connections, transaction

    from ciclosec.assets.models import Asset, Repository
    from ciclosec.common.config import CicloSecConfig
    from ciclosec.common.models import ConfigurationState
    from ciclosec.scanners import tasks
    from ciclosec.scans.models import ScanRun

    if connection.vendor != "postgresql":
        pytest.skip("Concurrent revocation requires PostgreSQL")
    config = CicloSecConfig()
    config.mcp.enabled = True
    config.mcp.allow_run_scan = True
    config.scanning.execution.allow_on_demand = True
    config.scanning.execution.allow_repository_scanners_with_network = True
    monkeypatch.setattr(settings, "CICLOSEC_CONFIG", config)
    actor = get_user_model().objects.create_user(username="concurrent-mcp", is_staff=True)
    monkeypatch.setattr(mcp_server, "_scan_operator", lambda: actor)
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(tasks.scan_repository_task, "delay", sent.append)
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
                    keys = {
                        "mcp": "mcp.allow_run_scan",
                        "server": "mcp.enabled",
                        "on_demand": "scanning.execution.allow_on_demand",
                    }
                    key = keys[revoked]
                    state.overrides = {**state.overrides, key: False}
                    state.save(update_fields=["overrides"])
                locked.set()
                if not release.wait(15):
                    raise TimeoutError("Scan request did not reach authorization lock")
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
                with pytest.raises(PermissionError):
                    mcp_server.run_scan(asset_id=asset.pk, confirm=True)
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
    assert not ScanRun.objects.exists()
    assert not LogEntry.objects.exists()
    assert sent == []
