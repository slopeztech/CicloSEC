import json
from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from ciclosec.assets.ci_identities import create_ci_identity, rotate_ci_identity
from ciclosec.assets.models import Asset, Project, WebTarget
from ciclosec.intelligence import tasks
from ciclosec.intelligence.models import ManualSyncRequest
from ciclosec.intelligence.providers import SyncOutcome
from ciclosec.scanners import web_scans
from ciclosec.scans.models import ScanRun
from ciclosec.workflows.models import Workflow, WorkflowRun, WorkflowScanAttempt
from ciclosec.workflows.orchestration import process_workflow_run
from ciclosec.workflows.services import approve_ci_workflow, save_workflow

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


def _setup() -> tuple[object, Project, Workflow, object, str]:
    admin = get_user_model().objects.create_superuser(username="ci-workflow-admin")
    project = Project.objects.create(name="CI workflow project")
    asset = Asset.objects.create(name="CI asset", kind=Asset.Kind.REPOSITORY, project=project)
    identity, token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_export_sbom=False,
        can_execute_workflows=True,
    )
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ci-report",
        name="CI report",
        definition={
            "steps": [{"id": "report", "action": "report", "format": "json", "asset_id": asset.pk}]
        },
    )
    return admin, project, workflow, identity, token


def _post(client: Client, project_id: int, token: str, key: str = "job-1") -> object:
    return client.post(
        reverse("api-ci-workflow-runs", args=[project_id]),
        data=json.dumps({"alias": "ci-report", "idempotency_key": key, "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )


def test_ci_requires_approval_and_is_idempotent_with_report_access(client: Client) -> None:
    admin, project, workflow, identity, token = _setup()
    assert _post(client, project.pk, token).status_code == 401
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    first = _post(client, project.pk, token)
    assert first.status_code == 202
    run_id = first.json()["id"]
    assert _post(client, project.pk, token).json()["id"] == run_id
    assert WorkflowRun.objects.count() == 1
    process_workflow_run(run_id)
    status = client.get(
        reverse("api-ci-workflow-run", args=[project.pk, run_id]),
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert status.json()["status"] == "succeeded"
    report = client.get(
        reverse("api-ci-workflow-report", args=[project.pk, run_id, "report"]),
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert report.status_code == 200
    assert b'"asset_id"' in report.content
    client.force_login(admin)
    dashboard = client.get(reverse("workflows")).content.decode()
    assert "CI · Identidad: pipeline · Aprobado por: ci-workflow-admin" in dashboard
    other = Project.objects.create(name="Unrelated project")
    assert _post(client, other.pk, token, "other").status_code == 401


@pytest.mark.parametrize("revoked", ["admin", "identity", "version"])
def test_ci_revocation_stops_later_actions(client: Client, revoked: str) -> None:
    admin, project, workflow, identity, token = _setup()
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    run_id = _post(client, project.pk, token).json()["id"]
    if revoked == "admin":
        admin.is_active = False
        admin.save(update_fields=["is_active"])
    elif revoked == "identity":
        identity.revoked_at = timezone.now()
        identity.save(update_fields=["revoked_at"])
    else:
        save_workflow(
            actor_id=admin.pk,
            project_id=project.pk,
            workflow_id=workflow.pk,
            alias=workflow.alias,
            name=workflow.name,
            definition=workflow.versions.get().definition,
        )
    process_workflow_run(run_id)
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.FAILED


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("revoked", [False, True])
def test_ci_intelligence_continuation(
    client: Client, monkeypatch: pytest.MonkeyPatch, revoked: bool
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Intelligence reservations require PostgreSQL")
    admin, project, _, identity, token = _setup()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ci-epss",
        name="EPSS",
        definition={"steps": [{"id": "sync", "action": "sync_intelligence", "provider": "epss"}]},
    )
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    deliveries = []
    monkeypatch.setattr(tasks.sync_epss_task, "apply_async", lambda **kw: deliveries.append(kw))
    outcomes = iter(
        [
            SyncOutcome("epss", "partial", 1, continue_bootstrap=True),
            SyncOutcome("epss", "succeeded", 1, coverage_complete=True),
        ]
    )
    monkeypatch.setattr(tasks, "sync_epss", lambda: next(outcomes))
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": "ci-epss", "idempotency_key": "epss-job", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert response.status_code == 202
    process_workflow_run(response.json()["id"])
    request = ManualSyncRequest.objects.get(provider="epss")
    tasks.sync_epss_task.apply(task_id=str(request.task_id), throw=True)
    if revoked:
        identity.revoked_at = timezone.now()
        identity.save(update_fields=["revoked_at"])
    child = deliveries[-1]
    outcome = tasks.sync_epss_task.apply(task_id=child["task_id"], throw=True).result
    request.refresh_from_db()
    if revoked:
        assert outcome["status"] == "failed"
        assert request.delivery_error == "workflow_authorization_revoked"
    else:
        assert outcome["status"] == "succeeded"
        process_workflow_run(response.json()["id"])
        status = client.get(
            reverse("api-ci-workflow-run", args=[project.pk, response.json()["id"]]),
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        assert status.json()["status"] == "succeeded"


def test_rotated_credential_requires_a_new_approval(client: Client) -> None:
    admin, project, workflow, identity, token = _setup()
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    new_token = rotate_ci_identity(
        actor_id=admin.pk, identity_id=identity.pk, expires_at=timezone.now() + timedelta(days=1)
    )
    assert _post(client, project.pk, token).status_code == 401
    assert _post(client, project.pk, new_token).status_code == 401
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    assert _post(client, project.pk, new_token).status_code == 202


def test_ci_run_and_idempotency_key_are_identity_and_version_scoped(client: Client) -> None:
    admin, project, workflow, identity, token = _setup()
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    run_id = _post(client, project.pk, token).json()["id"]
    _, other_token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="other pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_export_sbom=False,
        can_execute_workflows=True,
    )
    url = reverse("api-ci-workflow-run", args=[project.pk, run_id])
    assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {other_token}").status_code == 404
    save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        workflow_id=workflow.pk,
        alias=workflow.alias,
        name=workflow.name,
        definition=workflow.versions.get().definition,
    )
    assert _post(client, project.pk, token).status_code == 409
    assert _post(client, project.pk, token, "new-key").status_code == 401


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("revoked", ["identity", "version"])
def test_ci_scan_worker_rechecks_approval_before_external_activity(
    client: Client, monkeypatch: pytest.MonkeyPatch, revoked: str
) -> None:
    admin, project, _, identity, token = _setup()
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    asset = Asset.objects.create(name="Synthetic web", kind=Asset.Kind.DOMAIN, project=project)
    WebTarget.objects.create(
        asset=asset,
        host="example.com",
        verified_at=timezone.now(),
        verified_until=timezone.now() + timedelta(days=1),
    )
    definition = {"steps": [{"id": "scan", "action": "scan", "asset_id": asset.pk}]}
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ci-scan",
        name="CI scan",
        definition=definition,
    )
    approve_ci_workflow(
        actor_id=admin.pk, version_id=workflow.versions.get().pk, identity_id=identity.pk
    )
    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", lambda _: None)
    response = client.post(
        reverse("api-ci-workflow-runs", args=[project.pk]),
        data=json.dumps({"alias": "ci-scan", "idempotency_key": "scan-job", "confirm": True}),
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    assert response.status_code == 202
    run_id = response.json()["id"]
    process_workflow_run(run_id)
    scan_id = WorkflowScanAttempt.objects.get(step__run_id=run_id).scan_id
    if revoked == "identity":
        identity.revoked_at = timezone.now()
        identity.save(update_fields=["revoked_at"])
    else:
        save_workflow(
            actor_id=admin.pk,
            project_id=project.pk,
            workflow_id=workflow.pk,
            alias=workflow.alias,
            name=workflow.name,
            definition=definition,
        )

    def unexpected_probe(**kwargs: object) -> None:
        pytest.fail("The scanner started after CI authorization was revoked")

    monkeypatch.setattr(web_scans, "probe_target", unexpected_probe)
    assert web_scans.scan_registered_web_target(scan_id).status == ScanRun.Status.CANCELLED
    process_workflow_run(run_id)
    assert WorkflowRun.objects.get(pk=run_id).status == WorkflowRun.Status.FAILED
