import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from django.conf import settings
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from mcp.server.mcpserver.exceptions import ToolError
from rest_framework.exceptions import ValidationError as AccountValidationError

from ciclosec.assets.ci_identities import create_ci_identity
from ciclosec.assets.models import Project
from ciclosec.mcp import server
from ciclosec.workflows.account_actions import create_user_step
from ciclosec.workflows.execution import claim_ready_steps, complete_step, create_run
from ciclosec.workflows.models import Workflow, WorkflowRun
from ciclosec.workflows.orchestration import process_workflow_run
from ciclosec.workflows.services import approve_ci_workflow, save_workflow

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state"),
]


def _workflow(role: str = "standard") -> tuple[object, Project, Workflow]:
    admin = get_user_model().objects.create_superuser(
        username="account-workflow-admin", password="isolated-test-password"
    )
    project = Project.objects.create(name="Account workflow project")
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="create-account",
        name="Create account",
        definition={"steps": [
            {"id": "account", "action": "create_user", "username": "new-user", "role": role}
        ]},
    )
    return admin, project, workflow


@pytest.mark.parametrize(
    ("role", "staff", "superuser"),
    [("standard", False, False), ("staff", True, False), ("superuser", True, True)],
)
def test_account_step_is_atomic_audited_and_not_repeated(
    role: str, staff: bool, superuser: bool
) -> None:
    admin, _, workflow = _workflow(role)
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    process_workflow_run(run.pk)
    process_workflow_run(run.pk)
    user = get_user_model().objects.get(username="new-user")
    assert user.is_staff is staff
    assert user.is_superuser is superuser
    assert not user.has_usable_password()
    assert LogEntry.objects.filter(user_id=admin.pk, object_id=str(user.pk)).exists()
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED
    assert run.steps.get().attempts == 1


def test_existing_username_fails_without_modifying_account() -> None:
    admin, _, workflow = _workflow("superuser")
    existing = get_user_model().objects.create_user(username="new-user", password="unchanged")
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    process_workflow_run(run.pk)
    existing.refresh_from_db()
    run.refresh_from_db()
    assert existing.check_password("unchanged")
    assert not existing.is_superuser
    assert run.status == WorkflowRun.Status.FAILED


def test_account_step_cannot_be_completed_without_creating_an_account() -> None:
    admin, _, workflow = _workflow()
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id=claim.step_id, token=claim.token, outcome="succeeded")
    assert not get_user_model().objects.filter(username="new-user").exists()


def test_dashboard_displays_accounts_and_roles_before_execution_and_approval(
    client: Client,
) -> None:
    admin, _, _ = _workflow("superuser")
    client.force_login(admin)
    response = client.get(reverse("workflows"))
    assert response.status_code == 200
    assert "new-user — superadministrador" in response.content.decode()
    assert "autoriza todas las cuentas y roles" in response.content.decode()


def test_concurrent_workers_cannot_create_account_twice() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent claim fencing requires PostgreSQL")
    admin, _, workflow = _workflow("staff")
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    barrier = Barrier(2)

    def create() -> str:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            try:
                create_user_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)
                return "created"
            except ValidationError:
                return "stale"
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: create(), range(2)))
    assert sorted(outcomes) == ["created", "stale"]
    assert get_user_model().objects.filter(username="new-user").count() == 1
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


def test_account_creation_rolls_back_if_role_update_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, _, workflow = _workflow("superuser")
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)

    def reject_role(*args: object, **kwargs: object) -> None:
        raise AccountValidationError("Role update failed")

    monkeypatch.setattr(
        "ciclosec.workflows.account_actions.account_services.update_account", reject_role
    )
    process_workflow_run(run.pk)
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.FAILED
    assert not get_user_model().objects.filter(username="new-user").exists()


def test_mcp_requires_account_permission_at_request_and_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _workflow("superuser")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "account-workflow-admin")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "isolated-test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)
    with pytest.raises(ToolError, match="not authorized"):
        server.run_workflow("create-account", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", True)
    run_id = server.run_workflow("create-account", True)["run_id"]
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", False)
    process_workflow_run(run_id)
    assert not get_user_model().objects.filter(username="new-user").exists()
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.FAILED


def test_mcp_creates_account_when_both_permissions_are_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _workflow("staff")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", "account-workflow-admin")
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "isolated-test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", True)
    run_id = server.run_workflow("create-account", True)["run_id"]
    process_workflow_run(run_id)
    user = get_user_model().objects.get(username="new-user")
    assert user.is_staff and not user.is_superuser and not user.has_usable_password()
    assert server.get_workflow_run(run_id)["status"] == "succeeded"


def test_ci_requires_separate_account_permission_and_rechecks_it(client: Client) -> None:
    admin, project, workflow = _workflow("superuser")
    identity, token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_export_sbom=False,
        can_execute_workflows=True,
    )
    with pytest.raises(PermissionDenied):
        approve_ci_workflow(
            actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
        )
    identity.can_create_workflow_users = True
    identity.save(update_fields=["can_create_workflow_users"])
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": workflow.alias, "idempotency_key": "test", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert response.status_code == 202
    identity.can_create_workflow_users = False
    identity.save(update_fields=["can_create_workflow_users"])
    process_workflow_run(response.json()["id"])
    assert not get_user_model().objects.filter(username="new-user").exists()
    assert WorkflowRun.objects.get(pk=response.json()["id"]).status == WorkflowRun.Status.FAILED


def test_ci_permission_can_be_provisioned_and_creates_account(client: Client) -> None:
    admin, project, workflow = _workflow("staff")
    client.force_login(admin)
    identity_response = client.post(
        reverse("api-admin-ci-identities"),
        data=json.dumps({
            "name": "account pipeline",
            "project_id": project.pk,
            "expires_at": (timezone.now() + timedelta(days=1)).isoformat(),
            "can_import_sbom": False,
            "can_export_sbom": False,
            "can_execute_workflows": True,
            "can_create_workflow_users": True,
            "confirm": True,
        }),
        content_type="application/json",
    )
    assert identity_response.status_code == 201
    identity = identity_response.json()
    assert identity["can_create_workflow_users"] is True
    approve_ci_workflow(
        actor_id=admin.pk,
        version_id=workflow.versions.get().pk,
        identity_id=identity["id"],
    )
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": workflow.alias, "idempotency_key": "approved", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {identity['token']}",
    )
    assert response.status_code == 202
    process_workflow_run(response.json()["id"])
    account = get_user_model().objects.get(username="new-user")
    assert account.is_staff and not account.is_superuser and not account.has_usable_password()
    assert WorkflowRun.objects.get(pk=response.json()["id"]).status == WorkflowRun.Status.SUCCEEDED


def _state_workflow(admin, project, user_id: int, active: bool) -> Workflow:
    return save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="account-state",
        name="Account state",
        definition={"steps": [
            {"id": "account", "action": "set_user_active", "user_id": user_id, "active": active}
        ]},
    )


@pytest.mark.parametrize("active", [True, False])
def test_account_state_step_is_atomic_and_audited(active: bool) -> None:
    admin, project, _ = _workflow()
    user = get_user_model().objects.create_user(username="target", is_active=not active)
    workflow = _state_workflow(admin, project, user.pk, active)
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id=claim.step_id, token=claim.token, outcome="succeeded")
    process_workflow_run(run.pk)
    process_workflow_run(run.pk)
    user.refresh_from_db()
    run.refresh_from_db()
    assert user.is_active is active
    assert run.status == WorkflowRun.Status.SUCCEEDED
    assert run.steps.get().attempts == 1
    assert LogEntry.objects.filter(user_id=admin.pk, object_id=str(user.pk)).exists()


def test_account_state_step_cannot_deactivate_operator() -> None:
    admin, project, _ = _workflow()
    workflow = _state_workflow(admin, project, admin.pk, False)
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    process_workflow_run(run.pk)
    admin.refresh_from_db()
    run.refresh_from_db()
    assert admin.is_active
    assert run.status == WorkflowRun.Status.FAILED


def test_account_state_step_cannot_deactivate_last_usable_admin() -> None:
    admin, project, _ = _workflow()
    actor = get_user_model().objects.create_superuser(username="other-admin")
    workflow = _state_workflow(actor, project, admin.pk, False)
    run = create_run(actor_id=actor.pk, workflow_id=workflow.pk)
    process_workflow_run(run.pk)
    admin.refresh_from_db()
    run.refresh_from_db()
    assert admin.is_active
    assert run.status == WorkflowRun.Status.FAILED


@pytest.mark.parametrize("revoked", [False, True])
def test_ci_account_state_requires_and_rechecks_specific_permission(
    client: Client, revoked: bool
) -> None:
    admin, project, _ = _workflow()
    user = get_user_model().objects.create_user(username="target")
    workflow = _state_workflow(admin, project, user.pk, False)
    identity, token = create_ci_identity(
        actor_id=admin.pk, project_id=project.pk, name="state-pipeline",
        expires_at=timezone.now() + timedelta(days=1), can_import_sbom=False,
        can_export_sbom=False, can_execute_workflows=True, can_create_workflow_users=True,
    )
    with pytest.raises(PermissionDenied):
        approve_ci_workflow(
            actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
        )
    identity.can_manage_workflow_users = True
    identity.save(update_fields=["can_manage_workflow_users"])
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": workflow.alias, "idempotency_key": "state", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert response.status_code == 202
    if revoked:
        identity.can_manage_workflow_users = False
        identity.save(update_fields=["can_manage_workflow_users"])
    process_workflow_run(response.json()["id"])
    user.refresh_from_db()
    assert user.is_active is revoked
    assert WorkflowRun.objects.get(pk=response.json()["id"]).status == (
        WorkflowRun.Status.FAILED if revoked else WorkflowRun.Status.SUCCEEDED
    )


@pytest.mark.parametrize("revoked", [False, True])
def test_mcp_account_state_rechecks_permission(
    monkeypatch: pytest.MonkeyPatch, revoked: bool
) -> None:
    admin, project, _ = _workflow()
    user = get_user_model().objects.create_user(username="target")
    workflow = _state_workflow(admin, project, user.pk, False)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "isolated-test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", True)
    run_id = server.run_workflow(workflow.alias, True)["run_id"]
    if revoked:
        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_account_management", False)
    process_workflow_run(run_id)
    user.refresh_from_db()
    assert user.is_active is revoked
    assert WorkflowRun.objects.get(pk=run_id).status == (
        WorkflowRun.Status.FAILED if revoked else WorkflowRun.Status.SUCCEEDED
    )


def test_ci_account_state_permission_can_be_provisioned(client: Client) -> None:
    admin, project, _ = _workflow()
    user = get_user_model().objects.create_user(username="target")
    workflow = _state_workflow(admin, project, user.pk, False)
    client.force_login(admin)
    response = client.post(
        reverse("api-admin-ci-identities"),
        data=json.dumps({
            "name": "state pipeline",
            "project_id": project.pk,
            "expires_at": (timezone.now() + timedelta(days=1)).isoformat(),
            "can_import_sbom": False,
            "can_export_sbom": False,
            "can_execute_workflows": True,
            "can_manage_workflow_users": True,
            "confirm": True,
        }),
        content_type="application/json",
    )
    assert response.status_code == 201
    identity = response.json()
    assert identity["can_manage_workflow_users"] is True
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity["id"]
    )
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": workflow.alias, "idempotency_key": "approved", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {identity['token']}",
    )
    assert response.status_code == 202
    process_workflow_run(response.json()["id"])
    user.refresh_from_db()
    assert not user.is_active


def test_ci_account_state_permission_requires_workflow_permission() -> None:
    admin, project, _ = _workflow()
    with pytest.raises(ValidationError):
        create_ci_identity(
            actor_id=admin.pk,
            project_id=project.pk,
            name="state without workflows",
            expires_at=timezone.now() + timedelta(days=1),
            can_import_sbom=False,
            can_export_sbom=False,
            can_manage_workflow_users=True,
        )


def test_dashboard_displays_account_state_targets(client: Client) -> None:
    admin, project, _ = _workflow()
    user = get_user_model().objects.create_user(username="target")
    _state_workflow(admin, project, user.pk, False)
    client.force_login(admin)
    editor = client.get(reverse("workflow-create")).content.decode()
    dashboard = client.get(reverse("workflows")).content.decode()
    assert 'value="set_user_active"' in editor
    assert f"target (#{user.pk})" in editor
    assert f"Cuenta #{user.pk} — desactivar" in dashboard
