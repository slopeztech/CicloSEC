import asyncio

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client
from django.urls import reverse
from mcp.client import ClientSession
from mcp.client._memory import InMemoryTransport
from mcp.server.mcpserver.exceptions import ToolError

from ciclosec.assets.models import Asset, Project
from ciclosec.intelligence import tasks
from ciclosec.intelligence.models import ManualSyncRequest
from ciclosec.intelligence.providers import SyncOutcome
from ciclosec.mcp import server
from ciclosec.workflows.models import WorkflowRun
from ciclosec.workflows.orchestration import process_workflow_run
from ciclosec.workflows.services import save_workflow

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state"),
]


def _setup(monkeypatch: pytest.MonkeyPatch) -> None:
    admin = get_user_model().objects.create_superuser(
        username="workflow-mcp", password="workflow-mcp-password"
    )
    project = Project.objects.create(name="MCP workflow")
    asset = Asset.objects.create(name="Asset", kind=Asset.Kind.REPOSITORY, project=project)
    save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="mcp-report",
        name="MCP report",
        definition={
            "steps": [{"id": "report", "action": "report", "asset_id": asset.pk, "format": "json"}]
        },
    )
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "workflow-mcp-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)


def test_mcp_workflow_requires_action_permission_and_returns_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup(monkeypatch)
    with pytest.raises(ToolError, match="not authorized"):
        server.run_workflow("mcp-report", True)
    assert not WorkflowRun.objects.exists()
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", True)
    with pytest.raises(ToolError, match="confirmation"):
        server.run_workflow("mcp-report", False)
    result = server.run_workflow("mcp-report", True)
    run_id = result["run_id"]
    assert isinstance(run_id, int)
    assert server.get_workflow_run(run_id)["status"] == "running"
    process_workflow_run(run_id)
    assert server.get_workflow_run(run_id)["status"] == "succeeded"
    report = server.get_workflow_run_report(run_id, "report")
    assert '"asset_id"' in report.content[0].resource.text
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", False)
    with pytest.raises(ToolError, match="not authorized"):
        server.get_workflow_run_report(run_id, "report")


def test_mcp_permission_revocation_prevents_later_action(monkeypatch: pytest.MonkeyPatch) -> None:
    _setup(monkeypatch)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", True)
    result = server.run_workflow("mcp-report", True)
    run_id = result["run_id"]
    assert isinstance(run_id, int)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", False)
    process_workflow_run(run_id)
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.FAILED


@pytest.mark.parametrize("revoked", [False, True])
def test_mcp_intelligence_continuation(monkeypatch: pytest.MonkeyPatch, revoked: bool) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Intelligence reservations require PostgreSQL")
    _setup(monkeypatch)
    admin = get_user_model().objects.get(username="workflow-mcp")
    project = Project.objects.get(name="MCP workflow")
    save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="mcp-osv",
        name="OSV",
        definition={"steps": [{"id": "sync", "action": "sync_intelligence", "provider": "osv"}]},
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", True)
    deliveries = []
    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", lambda **kw: deliveries.append(kw))
    outcomes = iter(
        [
            SyncOutcome("osv", "partial", 1, continue_bootstrap=True),
            SyncOutcome("osv", "succeeded", 1, coverage_complete=True),
        ]
    )
    monkeypatch.setattr(tasks, "sync_osv", lambda: next(outcomes))
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    run_id = server.run_workflow("mcp-osv", True)["run_id"]
    process_workflow_run(run_id)
    request = ManualSyncRequest.objects.get(provider="osv")
    tasks.sync_osv_task.apply(task_id=str(request.task_id), throw=True)
    if revoked:
        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_intelligence_sync", False)
    child = deliveries[-1]
    outcome = tasks.sync_osv_task.apply(
        task_id=child["task_id"], kwargs=child["kwargs"], throw=True
    ).result
    request.refresh_from_db()
    if revoked:
        assert outcome["status"] == "failed"
        assert request.delivery_error == "workflow_authorization_revoked"
    else:
        assert outcome["status"] == "succeeded"
        process_workflow_run(run_id)
        assert server.get_workflow_run(run_id)["status"] == "succeeded"


def test_dashboard_identifies_mcp_workflow_operator(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup(monkeypatch)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", True)
    server.run_workflow("mcp-report", True)
    client.force_login(get_user_model().objects.get(username="workflow-mcp"))
    dashboard = client.get(reverse("workflows")).content.decode()
    assert "MCP · Operador: workflow-mcp" in dashboard


def test_official_mcp_client_executes_and_collects_workflow_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _setup(monkeypatch)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_report_generation", True)

    async def start() -> tuple[bool | None, int]:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                denied = await client.call_tool(
                    "run_workflow", {"alias": "mcp-report", "confirm": "true"}
                )
                result = await client.call_tool(
                    "run_workflow", {"alias": "mcp-report", "confirm": True}
                )
                return denied.is_error, result.structured_content["run_id"]

    denied, run_id = asyncio.run(start())
    assert denied
    process_workflow_run(run_id)

    async def collect() -> tuple[object, object]:
        async with InMemoryTransport(server.server) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                status = await client.call_tool("get_workflow_run", {"run_id": run_id})
                report = await client.call_tool(
                    "get_workflow_run_report", {"run_id": run_id, "step_id": "report"}
                )
                return status.structured_content, report.content

    status, content = asyncio.run(collect())
    assert status["status"] == "succeeded"
    assert '"asset_id"' in content[0].resource.text
