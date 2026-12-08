"""MCP tool registration and read-only contract tests."""

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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
        "get_asset",
        "get_asset_source",
        "get_web_target",
        "get_ip_target",
        "list_ip_ports",
        "get_web_checks",
        "get_configuration",
        "change_configuration",
        "get_asset_coverage",
        "list_scan_history",
        "get_scan",
        "get_scan_coverage",
        "list_sbom_components",
        "list_sbom_licenses",
        "get_license_catalog",
        "list_license_groups",
        "export_sbom_licenses",
        "search_component_impact",
        "get_sbom_dependency_graph",
        "compare_sbom_inventories",
        "list_findings",
        "get_finding",
        "get_intelligence_freshness",
        "get_manual_intelligence_sync_status",
        "request_intelligence_sync",
        "review_finding",
        "run_scan",
        "generate_report",
        "list_accounts",
        "get_account",
        "list_groups",
        "get_group",
        "list_permissions",
        "list_audit",
        "get_intelligence_provider",
        "create_account",
        "update_account",
        "change_account_password",
        "save_group",
        "delete_group",
        "cancel_scan",
        "list_report_history",
        "delete_report_history",
        "manage_asset",
        "manage_web_ownership",
        "manage_ip_authorization",
        "get_scan_schedule",
        "change_scan_schedule",
        "get_openapi_metadata",
        "manage_openapi_document",
        "list_web_verification_history",
        "list_ip_authorization_history",
        "get_ip_authorization_event",
        "get_dashboard",
        "get_scan_queue",
        "list_projects",
        "get_project",
        "manage_portfolio",
        "import_sbom",
        "list_sbom_imports",
        "get_sbom_import",
        "cancel_sbom_import",
        "export_sbom_import",
        "list_security_policies",
        "create_security_policy",
        "create_security_policy_version",
        "set_security_policy_enabled",
        "create_security_policy_exception",
        "revoke_security_policy_exception",
        "reevaluate_security_policy",
        "simulate_policy_evaluation",
        "list_policy_evaluations",
        "list_policy_violations",
        "review_policy_violation",
        "list_project_metric_snapshots",
        "compare_project_metric_snapshots",
        "import_vex",
        "list_vex_imports",
        "review_vex_statement",
        "export_vex",
        "list_private_advisories",
        "list_sbom_services",
        "run_workflow",
        "get_workflow_run",
        "get_workflow_run_report",
    }
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is (
            tool.name not in {
                "request_intelligence_sync", "review_finding", "review_policy_violation",
                "run_scan", "generate_report",
                "change_configuration",
                "create_account", "update_account", "change_account_password",
                "save_group", "delete_group",
                "cancel_scan",
                "delete_report_history",
                "manage_asset",
                "manage_web_ownership", "manage_ip_authorization",
                "change_scan_schedule",
                "manage_openapi_document",
                "import_sbom", "cancel_sbom_import", "export_sbom_import",
                "export_sbom_licenses",
                "manage_portfolio",
                "create_security_policy",
                "create_security_policy_version",
                "set_security_policy_enabled",
                "create_security_policy_exception",
                "revoke_security_policy_exception",
                "reevaluate_security_policy",
                "simulate_policy_evaluation",
                "import_vex", "review_vex_statement", "export_vex",
                "run_workflow", "get_workflow_run_report",
            }
        )
        if tool.name not in {
            "generate_report", "export_sbom_import", "export_sbom_licenses",
            "export_vex", "get_workflow_run_report",
        }:
            assert tool.output_schema is not None
        else:
            assert tool.output_schema is None
    assert tools_by_name["request_intelligence_sync"].annotations.open_world_hint is True
    assert tools_by_name["run_scan"].annotations.open_world_hint is True


@pytest.mark.django_db
def test_mcp_get_asset_source_exposes_ids_but_not_credentials_or_challenges() -> None:
    from ciclosec.assets.models import Asset, ContainerImage, IPTarget, Repository, WebTarget

    repo_asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
    repo = Repository.objects.create(
        asset=repo_asset, owner="owner", repository_name="repo", credential_env="PRIVATE_TOKEN"
    )
    image_asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    image = ContainerImage.objects.create(asset=image_asset, image_reference="fixture:local")
    web_asset = Asset.objects.create(name="web", kind=Asset.Kind.DOMAIN)
    web = WebTarget.objects.create(asset=web_asset, host="example.org", challenge="private-token")
    ip_asset = Asset.objects.create(name="ip", kind=Asset.Kind.IP_ADDRESS)
    ip = IPTarget.objects.create(asset=ip_asset, address="8.8.8.8", ports=[443], max_ports=2)

    for asset, resource, source in (
        (repo_asset, "repository", repo),
        (image_asset, "container_image", image),
        (web_asset, "web_target", web),
        (ip_asset, "ip_target", ip),
    ):
        result = mcp_server.get_asset_source(asset.pk, resource)
        assert result.data["id"] == source.pk
        assert result.data["asset"] == asset.pk
        assert "PRIVATE_TOKEN" not in result.model_dump_json()
        assert "private-token" not in result.model_dump_json()
    with pytest.raises(ToolError, match="not found"):
        mcp_server.get_asset_source(repo_asset.pk, "web_target")


@pytest.mark.django_db
def test_mcp_single_record_queries_and_filters() -> None:
    from ciclosec.assets.models import Asset
    from ciclosec.findings.models import Finding, RiskAssessment
    from ciclosec.scans.models import ScanRun

    asset = Asset.objects.create(name="selected backend", kind=Asset.Kind.REPOSITORY)
    Asset.objects.create(name="disabled backend", kind=Asset.Kind.DOMAIN, enabled=False)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="test", status=ScanRun.Status.FAILED,
        error_summary="private-error",
    )
    ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.SUCCEEDED)
    finding = Finding.objects.create(
        asset=asset, scan_run=scan, source=Finding.Source.RUFF,
        kind=Finding.Kind.CODE_QUALITY, fingerprint="a" * 64, external_id="TEST-001",
        evidence={"scanner_output": "private-evidence"},
    )
    other_scan = ScanRun.objects.get(asset=asset, status=ScanRun.Status.SUCCEEDED)
    other = Finding.objects.create(
        asset=asset, scan_run=other_scan, source=Finding.Source.RUFF,
        kind=Finding.Kind.CODE_QUALITY, fingerprint="b" * 64, external_id="TEST-002",
    )
    RiskAssessment.objects.create(
        finding=finding, score=80, level=RiskAssessment.Level.HIGH,
        policy_version="test", factors={}, explanation="High priority",
    )
    assert mcp_server.get_asset(asset.pk).id == asset.pk
    assert mcp_server.list_assets(kind="repository", enabled=True, search="selected").total == 1
    assert mcp_server.get_scan(scan.pk).id == scan.pk
    assert "private-error" not in mcp_server.get_scan(scan.pk).model_dump_json()
    assert mcp_server.list_scan_history(status="failed").total == 1
    assert mcp_server.get_finding(finding.pk).id == finding.pk
    assert "private-evidence" not in mcp_server.get_finding(finding.pk).model_dump_json()
    assert mcp_server.list_findings(source="ruff", search="TEST-001").total == 1
    assert mcp_server.list_findings(source="trivy", search="TEST-001").total == 0
    assert mcp_server.list_findings(scan_id=scan.pk, search="selected backend").total == 1
    assert [item.id for item in mcp_server.list_findings(sort="risk").items] == [
        finding.pk, other.pk,
    ]
    from django.test import Client

    user = get_user_model().objects.create_user(username="finding-reader")
    client = Client()
    client.force_login(user)
    filtered = client.get("/api/findings/", {
        "scan": scan.pk, "search": "selected backend", "limit": 50,
    }).json()
    assert [item["id"] for item in filtered["items"]] == [finding.pk]
    ordered = client.get("/api/findings/", {"sort": "risk", "limit": 50}).json()
    assert [item["id"] for item in ordered["items"]] == [finding.pk, other.pk]
    with pytest.raises(ToolError, match="not found"):
        mcp_server.get_finding(finding.pk + 100)
    with pytest.raises(ValueError, match="Unsupported"):
        mcp_server.list_scan_history(status="invalid")


@pytest.mark.django_db
def test_mcp_scan_reports_uncertain_delivery_and_pending_cancellation() -> None:
    from ciclosec.assets.models import Asset
    from ciclosec.scans.models import ScanRun

    asset = Asset.objects.create(name="web", kind=Asset.Kind.DOMAIN)
    queued = ScanRun.objects.create(
        asset=asset, scanner_name="web-posture", status=ScanRun.Status.QUEUED,
        metadata={"initial_dispatch_pending": True},
    )
    running = ScanRun.objects.create(
        asset=asset, scanner_name="web-posture", status=ScanRun.Status.RUNNING,
        metadata={"cancel_requested_by_user_id": 1},
    )
    assert mcp_server.get_scan(queued.pk).dispatch_uncertain
    assert not mcp_server.get_scan(queued.pk).cancellation_pending
    assert mcp_server.get_scan(running.pk).cancellation_pending
    running.status = ScanRun.Status.CANCELLED
    running.save(update_fields=["status"])
    assert not mcp_server.get_scan(running.pk).cancellation_pending


@pytest.mark.django_db
def test_mcp_account_management_requires_opt_in_and_never_returns_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_superuser(
        username="account-mcp", password="old-strong-password"
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setenv("CICLOSEC_MCP_ACCOUNT_PASSWORD", "new-strong-password-123")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.list_accounts()
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", True)
    with pytest.raises(ToolError, match="confirmation"):
        mcp_server.create_account("new-mcp-user", confirm=False)
    result = mcp_server.create_account("new-mcp-user", confirm=True)
    assert "new-strong-password-123" not in result.model_dump_json()
    assert get_user_model().objects.get(pk=result.id).check_password("new-strong-password-123")
    group = mcp_server.save_group({"name": "mcp-reviewers", "permissions": []}, confirm=True)
    assert mcp_server.get_account(result.id).username == "new-mcp-user"
    assert mcp_server.get_group(group.id).name == "mcp-reviewers"
    updated = mcp_server.update_account(result.id, {"groups": [group.id]}, confirm=True)
    assert updated.groups == [group.id]
    assert mcp_server.delete_group(group.id, confirm=True) == {"deleted": True}
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", False)
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.update_account(result.id, {"is_active": False}, confirm=True)


@pytest.mark.django_db
def test_mcp_account_authorization_is_rechecked_after_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = get_user_model().objects.create_superuser(
        username="revoked-account-mcp", password="old-strong-password"
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", True)

    def authenticate_then_revoke() -> object:
        settings.CICLOSEC_CONFIG.mcp.allow_account_management = False
        return user

    monkeypatch.setattr(mcp_server, "_account_operator", authenticate_then_revoke)
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.save_group({"name": "should-not-exist"}, confirm=True)
    assert not mcp_server.Group.objects.exists()


@pytest.mark.django_db
def test_mcp_portfolio_management_is_opted_in_confirmed_and_audited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.contrib.admin.models import LogEntry
    from django.contrib.auth.models import Group

    from ciclosec.assets.models import Asset, Project, ProjectGroupGrant, ProjectTag, ProjectVersion

    admin = get_user_model().objects.create_superuser(
        username="portfolio-mcp", password="old-strong-password"
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.list_projects()
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_portfolio_management", True)
    with pytest.raises(ToolError, match="confirmation"):
        mcp_server.manage_portfolio("create_project", confirm=False, name="Denied")

    project_data = mcp_server.manage_portfolio(
        "create_project", confirm=True, name="MCP portfolio"
    )
    project_id = int(project_data["id"])
    version_data = mcp_server.manage_portfolio(
        "create_version", confirm=True, project_id=project_id, name="1.0"
    )
    version_id = int(version_data["id"])
    tag_data = mcp_server.manage_portfolio(
        "save_tag", confirm=True, name="production"
    )
    tag_id = int(tag_data["id"])
    group = Group.objects.create(name="mcp-project-readers")
    mcp_server.manage_portfolio(
        "set_tag", confirm=True, project_id=project_id, tag_id=tag_id, present=True
    )
    mcp_server.manage_portfolio(
        "save_grant", confirm=True, project_id=project_id, group_id=group.pk,
        can_read=True, can_operate=False, can_export_sbom=True,
    )
    asset = Asset.objects.create(name="mcp-asset", kind=Asset.Kind.REPOSITORY)
    assignment = mcp_server.manage_portfolio(
        "assign_asset", confirm=True, asset_id=asset.pk, project_id=project_id
    )
    assert assignment["project_id"] == project_id
    detail = mcp_server.get_project(project_id)
    assert detail["versions"] == [{"id": version_id, "name": "1.0", "archived": False}]
    assert detail["tags"] == [{"id": tag_id, "name": "production"}]
    assert detail["group_grants"] == [{
        "group_id": group.pk, "can_read": True, "can_operate": False,
        "can_export_sbom": True, "can_export_vex": False,
    }]
    assert mcp_server.list_projects()["total"] == 1
    assert Project.objects.filter(pk=project_id).exists()
    assert ProjectVersion.objects.filter(pk=version_id).exists()
    assert ProjectTag.objects.filter(pk=tag_id).exists()
    assert ProjectGroupGrant.objects.filter(project_id=project_id, group=group).exists()
    assert LogEntry.objects.filter(user=admin, change_message__contains="(MCP)").count() >= 5


@pytest.mark.django_db
def test_mcp_policy_admin_and_evaluation_tools_are_opted_in_and_scoped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import timedelta

    from django.contrib.auth.models import Group
    from django.utils import timezone

    from ciclosec.assets.models import Asset
    from ciclosec.assets.portfolio import save_project, set_group_grant
    from ciclosec.common.models import ConfigurationState
    from ciclosec.findings.models import Finding
    from ciclosec.scans.models import ScanRun

    admin = get_user_model().objects.create_superuser(
        username="policy-mcp", password="old-strong-password"
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_portfolio_management", False)
    project = save_project(actor_id=admin.pk, name="MCP policy", parent_id=None, archived=False)
    asset = Asset.objects.create(
        name="policy-mcp-asset", kind=Asset.Kind.REPOSITORY, project=project
    )
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="mcp-fixture", status=ScanRun.Status.SUCCEEDED
    )
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="c" * 64,
        external_id="CVE-2026-9876",
        severity="critical",
    )
    rules = {
        "rules": [{
            "id": "critical-gate",
            "type": "severity_threshold",
            "minimum": "high",
            "outcome": "fail",
        }]
    }
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.create_security_policy(
            name="MCP gate", scope="project", project_id=project.pk,
            rules=rules, confirm=True,
        )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_portfolio_management", True)
    created = mcp_server.create_security_policy(
        name="MCP gate", scope="project", project_id=project.pk,
        rules=rules, confirm=True,
    )
    assert created["version"] == 1
    assert mcp_server.list_security_policies()["total"] == 1
    assert mcp_server.set_security_policy_enabled(
        created["id"], enabled=False, confirm=True
    )["enabled"] is False
    assert mcp_server.set_security_policy_enabled(
        created["id"], enabled=True, confirm=True
    )["enabled"] is True
    exception = mcp_server.create_security_policy_exception(
        policy_version_id=created["version_id"],
        rule_id="critical-gate",
        scope="project",
        project_id=project.pk,
        reason="Temporary compatibility exception",
        expires_at=timezone.now() + timedelta(days=1),
        confirm=True,
    )
    revoked = mcp_server.revoke_security_policy_exception(
        exception["id"], confirm=True
    )
    assert revoked["revoked_at"] is not None
    result = mcp_server.simulate_policy_evaluation(asset.pk, scan.pk)
    assert result.outcome == "fail"
    assert mcp_server.list_policy_evaluations(asset.pk).total == 1

    reader = get_user_model().objects.create_user(
        username="policy-mcp-reader", password="reader-password"
    )
    group = Group.objects.create(name="policy-mcp-readers")
    reader.groups.add(group)
    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    ConfigurationState.objects.update_or_create(
        pk=1, defaults={"overrides": {"access.project_isolation_enabled": True}}
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.access, "project_isolation_enabled", True)
    monkeypatch.setenv("CICLOSEC_MCP_READ_USERNAME", reader.username)
    monkeypatch.setenv("CICLOSEC_MCP_READ_PASSWORD", "reader-password")
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.simulate_policy_evaluation(asset.pk, scan.pk)


@pytest.mark.django_db
def test_mcp_cancel_scan_requires_permission_and_preserves_cooperative_semantics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.models import Asset
    from ciclosec.scans.models import ScanRun

    user = get_user_model().objects.create_user(
        username="cancel-mcp", password="old-strong-password", is_staff=True
    )
    asset = Asset.objects.create(name="web", kind=Asset.Kind.DOMAIN)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="web-posture", status=ScanRun.Status.RUNNING
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.cancel_scan(scan.pk, "web", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_scan_cancellation", True)
    with pytest.raises(ToolError, match="confirmation"):
        mcp_server.cancel_scan(scan.pk, "web", False)
    result = mcp_server.cancel_scan(scan.pk, "web", True)
    assert result.cancellation_pending and result.status == ScanRun.Status.RUNNING
    scan.refresh_from_db()
    assert scan.metadata["cancel_requested_by_user_id"] == user.pk


@pytest.mark.django_db
def test_mcp_asset_management_uses_confirmation_roles_and_source_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.models import Asset

    user = get_user_model().objects.create_user(
        username="asset-mcp", password="old-strong-password", is_staff=True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.manage_asset("asset", "create", {"name": "repo", "kind": "repository"}, True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_asset_management", True)
    with pytest.raises(ToolError, match="confirmation"):
        mcp_server.manage_asset("asset", "create", {"name": "repo", "kind": "repository"}, False)
    result = mcp_server.manage_asset(
        "asset", "create", {"name": "repo", "kind": "repository"}, True
    )
    asset_id = result["id"]
    assert isinstance(asset_id, int)
    with pytest.raises(ToolError, match="Invalid asset"):
        mcp_server.manage_asset(
            "asset", "update", {"kind": "ip_address"}, True, resource_id=asset_id
        )
    with pytest.raises(ToolError, match="not authorized"):
        mcp_server.manage_asset("asset", "delete", {}, True, resource_id=asset_id)
    assert Asset.objects.filter(pk=asset_id).exists()
    user.is_superuser = True
    user.save(update_fields=["is_superuser"])
    assert mcp_server.manage_asset("asset", "delete", {}, True, resource_id=asset_id) == {
        "id": asset_id, "deleted": True
    }


@pytest.mark.django_db
def test_mcp_target_authorization_rechecks_roles_and_reviewed_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.models import Asset, IPAuthorizationEvent, IPTarget, WebTarget

    user = get_user_model().objects.create_user(
        username="scope-mcp", password="old-strong-password", is_staff=True
    )
    web_asset = Asset.objects.create(name="web", kind=Asset.Kind.DOMAIN)
    WebTarget.objects.create(asset=web_asset, host="example.org")
    ip_asset = Asset.objects.create(name="ip", kind=Asset.Kind.IP_ADDRESS)
    IPTarget.objects.create(asset=ip_asset, address="8.8.8.8", ports=[443], max_ports=2)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_target_authorization", True)
    monkeypatch.setattr(mcp_server.web_targets, "verify_dns_txt", lambda *_: True)
    challenge = mcp_server.manage_web_ownership(web_asset.pk, "challenge", True, method="dns")
    assert challenge.challenge
    assert mcp_server.manage_web_ownership(web_asset.pk, "verify", True).result == "verified"
    assert mcp_server.get_ip_target(ip_asset.pk).ports == [443]
    with pytest.raises(ToolError, match="superuser"):
        mcp_server.manage_ip_authorization(ip_asset.pk, "authorize", 0, True, "ticket-123")
    user.is_superuser = True
    user.save(update_fields=["is_superuser"])
    with pytest.raises(ToolError, match="scope changed"):
        mcp_server.manage_ip_authorization(ip_asset.pk, "authorize", 99, True, "ticket-123")
    result = mcp_server.manage_ip_authorization(ip_asset.pk, "authorize", 0, True, "ticket-123")
    assert result.authorized and result.ports == [443]
    assert IPAuthorizationEvent.objects.filter(asset=ip_asset, outcome="authorized").exists()
    assert mcp_server.list_web_verification_history(web_asset.pk).total == 2
    event = mcp_server.list_ip_authorization_history(ip_asset.pk).items[0]
    assert event.reference == "ticket-123"
    detail = mcp_server.get_ip_authorization_event(ip_asset.pk, event.id)
    assert detail.scope is not None and detail.scope.ports == [443]


@pytest.mark.django_db
def test_mcp_dashboard_and_queue_are_bounded_summaries() -> None:
    dashboard = mcp_server.get_dashboard()
    queue = mcp_server.get_scan_queue()
    assert dashboard.assets.limit == 20
    assert dashboard.scans.limit == 10
    assert queue.queued_count == 0


@pytest.mark.django_db
def test_mcp_openapi_document_is_loaded_only_from_host_and_not_returned(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from ciclosec.assets.models import Asset, OpenAPIDocument, WebTarget

    user = get_user_model().objects.create_user(
        username="openapi-mcp", password="old-strong-password", is_staff=True
    )
    asset = Asset.objects.create(name="web", kind=Asset.Kind.WEB_SERVICE)
    WebTarget.objects.create(asset=asset, host="example.org", scheme="https", port=443)
    document = tmp_path / "source.json"
    document.write_text('{"openapi":"3.0.0","info":{"title":"private-document"}}')
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setenv("CICLOSEC_MCP_OPENAPI_PATH", str(document))
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_openapi_management", True)
    assert mcp_server.manage_openapi_document(asset.pk, "upload", 0, True) == {"present": True}
    metadata = mcp_server.get_openapi_metadata(asset.pk)
    assert metadata.present and metadata.current_scope
    assert "private-document" not in metadata.model_dump_json()
    with pytest.raises(ToolError, match="HTTP 409"):
        mcp_server.manage_openapi_document(asset.pk, "delete", 99, True)
    assert OpenAPIDocument.objects.filter(target__asset=asset).exists()
    assert mcp_server.manage_openapi_document(asset.pk, "delete", 0, True) == {"present": False}
    assert not OpenAPIDocument.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_mcp_schedule_enabling_dispatches_after_commit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.assets.api import views as asset_views
    from ciclosec.assets.models import Asset, Repository
    from ciclosec.scans.models import ScanRun

    user = get_user_model().objects.create_user(
        username="schedule-mcp", password="old-strong-password", is_staff=True
    )
    asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="owner", repository_name="repo")
    sent: list[int] = []
    monkeypatch.setattr(
        asset_views, "dispatch_scheduled_scan", lambda scan: sent.append(scan.pk) or True
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", user.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "old-strong-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_scan_scheduling", True)
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.scanning.execution, "allow_repository_scanners_with_network", True
    )
    summary = mcp_server.get_scan_schedule(asset.pk)
    assert summary.source_fingerprint and "credential_env" not in summary.source
    result = mcp_server.change_scan_schedule(asset.pk, True, True, summary.source_fingerprint)
    assert result.scan_id is not None
    assert sent == [result.scan_id]
    assert ScanRun.objects.filter(pk=result.scan_id, asset=asset).exists()
    assert mcp_server.change_scan_schedule(asset.pk, False, True).status == "disabled"
    other = Asset.objects.create(name="repo-two", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=other, owner="owner", repository_name="repo-two")
    monkeypatch.setattr(asset_views, "dispatch_scheduled_scan", lambda scan: False)
    fingerprint = mcp_server.get_scan_schedule(other.pk).source_fingerprint
    with pytest.raises(ToolError, match=r"delivery is uncertain.*Scan ID: \d+"):
        mcp_server.change_scan_schedule(other.pk, True, True, fingerprint)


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
        justification_type = "other"
        comment = ""
        expires_at = None
        identity_id = None
        updated_at = None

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
