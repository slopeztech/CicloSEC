import json
from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from ciclosec.assets.ci_identities import create_ci_identity
from ciclosec.assets.models import Asset, CIIdentity, Project
from ciclosec.mcp import server
from ciclosec.scans.models import ScanRun
from ciclosec.web.models import WebPreferences
from ciclosec.workflows.execution import claim_ready_steps, complete_step, create_run
from ciclosec.workflows.models import WorkflowPolicyResult, WorkflowRun, WorkflowScanAttempt
from ciclosec.workflows.orchestration import process_workflow_run
from ciclosec.workflows.policy_actions import evaluate_policy_step
from ciclosec.workflows.scan_actions import reconcile_scan_step
from ciclosec.workflows.services import approve_ci_workflow, save_workflow

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


def _workflow(*, fail_on: list[str] | None = None):
    admin = get_user_model().objects.create_superuser(username="policy-workflow-admin")
    project = Project.objects.create(name="Policy workflow project")
    asset = Asset.objects.create(name="Policy asset", kind=Asset.Kind.REPOSITORY, project=project)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test", status=ScanRun.Status.SUCCEEDED)
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="policy-workflow",
        name="Policy workflow",
        definition={
            "steps": [
                {
                    "id": "policy",
                    "action": "evaluate_policy",
                    "scan_id": scan.pk,
                    "fail_on": fail_on or [],
                }
            ]
        },
    )
    return admin, project, asset, scan, workflow


@pytest.mark.parametrize(("fail_on", "status"), [([], "succeeded"), (["unknown"], "failed")])
def test_policy_step_records_result_and_applies_gate(fail_on, status):
    admin, _, _, scan, workflow = _workflow(fail_on=fail_on)
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="policy", token=claim.token, outcome="succeeded")
    evaluate_policy_step(run_id=run.pk, step_id="policy", token=claim.token)
    result = WorkflowPolicyResult.objects.get(step__run=run)
    assert result.scan_id == scan.pk
    assert result.outcome == "unknown" and result.policy_count == 0
    run.refresh_from_db()
    assert run.status == status
    with pytest.raises(ValidationError):
        evaluate_policy_step(run_id=run.pk, step_id="policy", token=claim.token)
    assert WorkflowPolicyResult.objects.count() == 1


def test_policy_step_rechecks_scan_project_before_evaluation():
    admin, _, asset, _, workflow = _workflow()
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    asset.project = Project.objects.create(name="Other project")
    asset.save(update_fields=["project"])
    with pytest.raises(PermissionDenied):
        evaluate_policy_step(run_id=run.pk, step_id="policy", token=claim.token)
    assert not WorkflowPolicyResult.objects.exists()


def test_policy_result_is_translated_in_workflow_history(client: Client) -> None:
    admin, _, _, _, workflow = _workflow()
    preference = WebPreferences.objects.create(user=admin, language="en")
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    evaluate_policy_step(run_id=run.pk, step_id="policy", token=claim.token)
    client.force_login(admin)

    english = client.get("/workflows/").content.decode()
    assert "Policies: Unknown" in english and "evaluation: Complete" in english

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/workflows/").content.decode()
    assert "Políticas: Desconocido" in spanish and "evaluación: Completa" in spanish


def test_policy_step_can_use_a_completed_scan_step():
    admin, project, asset, scan, _ = _workflow()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="scan-policy",
        name="Scan then evaluate",
        definition={
            "steps": [
                {"id": "scan", "action": "scan", "asset_id": asset.pk},
                {
                    "id": "policy",
                    "action": "evaluate_policy",
                    "scan_step": "scan",
                    "depends_on": ["scan"],
                },
            ]
        },
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    scan_claim = claim_ready_steps(run_id=run.pk)[0]
    state = run.steps.get(step_id="scan")
    WorkflowScanAttempt.objects.create(step=state, number=state.attempts, scan=scan)
    reconcile_scan_step(run_id=run.pk, step_id="scan", token=scan_claim.token)
    claim = claim_ready_steps(run_id=run.pk)[0]
    evaluate_policy_step(run_id=run.pk, step_id="policy", token=claim.token)
    assert WorkflowPolicyResult.objects.get(step__run=run).scan_id == scan.pk
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


def test_policy_step_rejects_scan_outside_project():
    admin, project, _, _, _ = _workflow()
    other = Project.objects.create(name="Other project")
    asset = Asset.objects.create(name="Other asset", kind=Asset.Kind.REPOSITORY, project=other)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    with pytest.raises(ValidationError):
        save_workflow(
            actor_id=admin.pk,
            project_id=project.pk,
            alias="outside",
            name="Outside",
            definition={
                "steps": [{"id": "policy", "action": "evaluate_policy", "scan_id": scan.pk}]
            },
        )


def test_policy_step_can_be_saved_run_and_viewed_in_dashboard(client: Client):
    admin, project, _, scan, _ = _workflow()
    client.force_login(admin)
    editor = client.get(reverse("workflow-create"))
    assert editor.status_code == 200
    assert 'value="evaluate_policy"' in editor.content.decode()
    response = client.post(
        reverse("workflow-create"),
        {
            "name": "Policy dashboard",
            "alias": "policy-dashboard",
            "project": project.pk,
            "definition": json.dumps(
                {"steps": [{"id": "policy", "action": "evaluate_policy", "scan_id": scan.pk}]}
            ),
        },
    )
    assert response.status_code == 302
    workflow = project.workflows.get(alias="policy-dashboard")
    response = client.post(
        reverse("workflow-run", args=[workflow.pk]), {"confirm": "on", "revision": 1}
    )
    assert response.status_code == 302
    run = WorkflowRun.objects.get(version__workflow=workflow)
    process_workflow_run(run.pk)
    dashboard = client.get(reverse("workflows")).content.decode()
    assert "Políticas: Desconocido" in dashboard
    assert "evaluación: Completa" in dashboard


def test_mcp_policy_step_requires_separate_permission(monkeypatch):
    admin, _, _, _, workflow = _workflow()
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)
    with pytest.raises(PermissionDenied):
        create_run(actor_id=admin.pk, workflow_id=workflow.pk, channel="mcp")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_policy_evaluation", True)
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk, channel="mcp")
    claim = claim_ready_steps(run_id=run.pk)[0]
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_policy_evaluation", False)
    with pytest.raises(PermissionDenied):
        evaluate_policy_step(run_id=run.pk, step_id="policy", token=claim.token)


def test_ci_policy_approval_requires_evaluation_permission():
    admin, project, _, _, workflow = _workflow()
    identity = CIIdentity.objects.create(
        project=project,
        created_by=admin,
        name="policy-ci",
        secret_sha256="a" * 64,
        expires_at=timezone.now() + timedelta(days=1),
        can_execute_workflows=True,
    )
    version = workflow.versions.get()
    with pytest.raises(PermissionDenied):
        approve_ci_workflow(actor_id=admin.pk, version_id=version.pk, identity_id=identity.pk)
    identity.can_evaluate_policy = True
    identity.save(update_fields=["can_evaluate_policy"])
    assert approve_ci_workflow(actor_id=admin.pk, version_id=version.pk, identity_id=identity.pk)


@pytest.mark.parametrize("revoked", [False, True])
def test_ci_policy_runs_or_stops_if_permission_revoked(client: Client, revoked: bool):
    admin, project, _, _, workflow = _workflow(fail_on=["unknown"])
    identity, token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="policy-pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_export_sbom=False,
        can_execute_workflows=True,
        can_evaluate_policy=True,
    )
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": workflow.alias, "idempotency_key": "policy", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert response.status_code == 202
    run_id = response.json()["id"]
    if revoked:
        identity.can_evaluate_policy = False
        identity.save(update_fields=["can_evaluate_policy"])
    process_workflow_run(run_id)
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.FAILED
    assert WorkflowPolicyResult.objects.filter(step__run_id=run_id).exists() is not revoked


@pytest.mark.parametrize("revoked", [False, True])
def test_mcp_policy_runs_or_stops_if_permission_revoked(monkeypatch, revoked: bool):
    admin, _, _, _, workflow = _workflow(fail_on=["unknown"])
    admin.set_password("policy-test-password")
    admin.save(update_fields=["password"])
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_USERNAME", admin.username)
    monkeypatch.setenv("CICLOSEC_MCP_ADMIN_PASSWORD", "policy-test-password")
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "enabled", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_workflow_execution", True)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_policy_evaluation", True)
    run_id = server.run_workflow(workflow.alias, True)["run_id"]
    if revoked:
        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_policy_evaluation", False)
    process_workflow_run(run_id)
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.FAILED
    assert WorkflowPolicyResult.objects.filter(step__run_id=run_id).exists() is not revoked
