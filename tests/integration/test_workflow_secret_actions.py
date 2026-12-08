import re
from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import Client
from django.utils import timezone
from mcp.server.mcpserver.exceptions import ToolError

from ciclosec.assets.ci_identities import create_ci_identity
from ciclosec.assets.models import Project
from ciclosec.mcp import server
from ciclosec.web.models import WebPreferences
from ciclosec.workflows.ci import create_ci_run
from ciclosec.workflows.execution import claim_ready_steps, create_run
from ciclosec.workflows.models import Workflow, WorkflowRun, WorkflowSecretResult
from ciclosec.workflows.orchestration import process_workflow_run
from ciclosec.workflows.secret_actions import manage_secret_step
from ciclosec.workflows.services import approve_ci_workflow, save_workflow

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state"),
]


def _secret_workflow(alias: str) -> tuple[object, Project, Workflow]:
    admin = get_user_model().objects.create_superuser(
        username=f"{alias}-admin", password="isolated-test-password"
    )
    project = Project.objects.create(name=f"{alias} project")
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias=alias,
        name="Manage test secret",
        definition={
            "steps": [
                {
                    "id": "set",
                    "action": "manage_secret",
                    "operation": "set",
                    "provider": "aws_secrets_manager",
                    "name": "workflow-test",
                    "environment_variable": "WORKFLOW_TEST_SECRET",
                }
            ]
        },
    )
    return admin, project, workflow


def _secret_run(alias: str) -> tuple[object, WorkflowRun]:
    admin, _, workflow = _secret_workflow(alias)
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    return admin, run


def _allow_test_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    config = settings.CICLOSEC_CONFIG.workflow_secrets
    monkeypatch.setattr(config, "providers", ["aws_secrets_manager"])
    monkeypatch.setattr(config, "allowed_environment_names", ["WORKFLOW_TEST_SECRET"])
    monkeypatch.setenv("WORKFLOW_TEST_SECRET", "synthetic-secret-value")


def test_secret_step_persists_only_metadata_and_finishes_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _allow_test_secret(monkeypatch)
    _, run = _secret_run("secret-success")
    claim = claim_ready_steps(run_id=run.pk)[0]
    sent_values: list[str] = []
    monkeypatch.setattr(
        "ciclosec.workflows.secret_actions._set_secret",
        lambda _provider, _name, value: sent_values.append(value),
    )

    manage_secret_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)

    result = WorkflowSecretResult.objects.get(step__run=run)
    run.refresh_from_db()
    assert sent_values == ["synthetic-secret-value"]
    assert result.delivery_status == WorkflowSecretResult.DeliveryStatus.SUCCEEDED
    assert result.secret_name_sha256 != "workflow-test"
    assert run.status == WorkflowRun.Status.SUCCEEDED


def test_secret_result_labels_follow_account_language(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    _allow_test_secret(monkeypatch)
    admin, run = _secret_run("secret-language")
    preference = WebPreferences.objects.create(user=admin, language="en")
    WorkflowSecretResult.objects.create(
        step=run.steps.get(step_id="set"),
        operation="set",
        provider="aws_secrets_manager",
        secret_name_sha256="0" * 64,
        delivery_status=WorkflowSecretResult.DeliveryStatus.SUCCEEDED,
    )
    client.force_login(admin)
    english = client.get("/workflows/").content.decode()
    assert "Secret: Create or update completed in AWS Secrets Manager" in english
    assert re.search(r"Create or update · AWS Secrets Manager · workflow-test", english)

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/workflows/").content.decode()
    assert "Secreto: Crear o actualizar completado en AWS Secrets Manager" in spanish
    assert re.search(r"Crear o actualizar · AWS Secrets Manager · workflow-test", spanish)


def test_secret_step_with_unobserved_provider_result_is_never_replayed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _allow_test_secret(monkeypatch)
    _, run = _secret_run("secret-uncertain")
    claim = claim_ready_steps(run_id=run.pk)[0]
    side_effects: list[str] = []

    def apply_then_lose_acknowledgement(_provider: str, _name: str, value: str) -> None:
        side_effects.append(value)
        raise RuntimeError("synthetic worker interruption after provider write")

    monkeypatch.setattr(
        "ciclosec.workflows.secret_actions._set_secret", apply_then_lose_acknowledgement
    )
    with pytest.raises(RuntimeError, match="synthetic worker interruption"):
        manage_secret_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)

    manage_secret_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)

    result = WorkflowSecretResult.objects.get(step__run=run)
    run.refresh_from_db()
    assert side_effects == ["synthetic-secret-value"]
    assert result.delivery_status == WorkflowSecretResult.DeliveryStatus.UNCERTAIN
    assert run.status == WorkflowRun.Status.UNCERTAIN


def test_ci_secret_permission_is_rechecked_before_provider_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _allow_test_secret(monkeypatch)
    admin, project, workflow = _secret_workflow("secret-ci")
    identity, token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="secret pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_export_sbom=False,
        can_execute_workflows=True,
        can_manage_workflow_secrets=True,
    )
    approve_ci_workflow(
        actor_id=admin.pk,
        version_id=workflow.versions.get().pk,
        identity_id=identity.pk,
    )
    run = create_ci_run(
        token=token,
        project_id=project.pk,
        alias=workflow.alias,
        idempotency_key="secret-ci-run",
    )
    provider_calls: list[str] = []
    monkeypatch.setattr(
        "ciclosec.workflows.secret_actions._set_secret",
        lambda *_args: provider_calls.append("called"),
    )
    identity.can_manage_workflow_secrets = False
    identity.save(update_fields=["can_manage_workflow_secrets"])

    process_workflow_run(run.pk)

    run.refresh_from_db()
    assert provider_calls == []
    assert run.status == WorkflowRun.Status.FAILED


def test_mcp_secret_permission_is_required_and_provider_action_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _allow_test_secret(monkeypatch)
    _, _, workflow = _secret_workflow("secret-mcp")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "secret-mcp-admin")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "isolated-test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_secret_management", False)

    with pytest.raises(ToolError, match="not authorized"):
        server.run_workflow(workflow.alias, True)

    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_secret_management", True)
    provider_calls: list[str] = []
    monkeypatch.setattr(
        "ciclosec.workflows.secret_actions._set_secret",
        lambda *_args: provider_calls.append("called"),
    )
    run_id = server.run_workflow(workflow.alias, True)["run_id"]
    process_workflow_run(run_id)

    assert provider_calls == ["called"]
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.SUCCEEDED
