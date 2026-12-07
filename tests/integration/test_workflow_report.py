from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection, connections
from django.utils import timezone

from ciclosec.assets.models import Asset, Project, WebTarget
from ciclosec.project.celery import build_beat_schedule
from ciclosec.scans.models import ReportHistoryEntry, ScanRun
from ciclosec.scans.report_renderers import MAX_REPORT_BYTES
from ciclosec.scans.reports import ReportError
from ciclosec.workflows.execution import claim_ready_steps, complete_step, create_run
from ciclosec.workflows.models import WorkflowReportArtifact, WorkflowRun
from ciclosec.workflows.report_actions import (
    cleanup_expired_workflow_reports,
    generate_report_step,
    get_workflow_report,
)
from ciclosec.workflows.scan_actions import reconcile_scan_step, start_scan_step
from ciclosec.workflows.services import save_workflow
from ciclosec.workflows.tasks import cleanup_workflow_reports_task

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


def _report_run(
    *, scan_scope: bool = False
) -> tuple[AbstractBaseUser, Project, Asset, WorkflowRun]:
    admin = get_user_model().objects.create_superuser(username="workflow-report-admin")
    project = Project.objects.create(name="Report project")
    asset = Asset.objects.create(name="Report asset", kind=Asset.Kind.REPOSITORY, project=project)
    if scan_scope:
        scan = ScanRun.objects.create(
            asset=asset, scanner_name="test", status=ScanRun.Status.SUCCEEDED
        )
        scope = {"scan_id": scan.pk}
    else:
        scope = {"asset_id": asset.pk}
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="report",
        name="Report",
        definition={"steps": [{"id": "report", "action": "report", "format": "json", **scope}]},
    )
    return admin, project, asset, create_run(actor_id=admin.pk, workflow_id=workflow.pk)


def test_report_is_rendered_audited_and_available_for_up_to_24_hours() -> None:
    admin, _, asset, run = _report_run()
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="report", token=claim.token, outcome="succeeded")
    with pytest.raises(ValidationError):
        generate_report_step(run_id=run.pk, step_id="report", token=uuid4())
    generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED
    artifact = WorkflowReportArtifact.objects.get(step__run=run)
    assert (
        timedelta(hours=23, minutes=59)
        < artifact.expires_at - artifact.created_at
        <= timedelta(hours=24)
    )
    result = get_workflow_report(actor_id=admin.pk, run_id=run.pk, step_id="report")
    assert result.content_type == "application/json"
    assert b'"asset_id": %d' % asset.pk in result.content
    assert 0 < len(result.content) <= MAX_REPORT_BYTES
    assert (
        ReportHistoryEntry.objects.filter(
            actor_id=admin.pk, asset_id_value=asset.pk, channel="workflow"
        ).count()
        == 1
    )
    ScanRun.objects.create(asset=asset, scanner_name="later")
    assert (
        get_workflow_report(actor_id=admin.pk, run_id=run.pk, step_id="report").content
        == result.content
    )
    with pytest.raises(ValidationError):
        generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    assert WorkflowReportArtifact.objects.count() == 1


def test_report_expiry_refuses_access_and_cleanup_removes_only_expired_content() -> None:
    admin, _, _, run = _report_run()
    claim = claim_ready_steps(run_id=run.pk)[0]
    generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    artifact = WorkflowReportArtifact.objects.get(step__run=run)
    other_run = create_run(actor_id=admin.pk, workflow_id=run.version.workflow_id)
    other_claim = claim_ready_steps(run_id=other_run.pk)[0]
    generate_report_step(run_id=other_run.pk, step_id="report", token=other_claim.token)
    WorkflowReportArtifact.objects.filter(pk=artifact.pk).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )
    with pytest.raises(ValidationError, match="expired"):
        get_workflow_report(actor_id=admin.pk, run_id=run.pk, step_id="report")
    assert cleanup_expired_workflow_reports() == 1
    assert WorkflowReportArtifact.objects.filter(step__run=other_run).exists()
    assert ReportHistoryEntry.objects.filter(channel="workflow").count() == 2


def test_scheduled_cleanup_executes_and_preserves_history() -> None:
    _, _, _, run = _report_run()
    claim = claim_ready_steps(run_id=run.pk)[0]
    generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    WorkflowReportArtifact.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    entry = build_beat_schedule(settings.CICLOSEC_CONFIG)["cleanup-workflow-reports"]
    assert entry["task"] == cleanup_workflow_reports_task.name
    assert entry["schedule"] == timedelta(minutes=1)
    assert cleanup_workflow_reports_task.run() == 1
    assert not WorkflowReportArtifact.objects.exists()
    assert ReportHistoryEntry.objects.filter(channel="workflow").count() == 1


@pytest.mark.parametrize("reason", ["deactivated", "moved", "archived"])
def test_report_checks_authorization_and_scope_before_generation(reason: str) -> None:
    admin, project, asset, run = _report_run(scan_scope=True)
    claim = claim_ready_steps(run_id=run.pk)[0]
    if reason == "deactivated":
        admin.is_active = False
        admin.save(update_fields=["is_active"])
    elif reason == "moved":
        asset.project = Project.objects.create(name="Other project")
        asset.save(update_fields=["project"])
    else:
        project.archived = True
        project.save(update_fields=["archived"])
    with pytest.raises((PermissionDenied, ValidationError)):
        generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    assert not WorkflowReportArtifact.objects.exists()
    assert not ReportHistoryEntry.objects.exists()


def test_report_collection_requires_active_admin_and_current_project_scope() -> None:
    admin, project, asset, run = _report_run()
    regular = get_user_model().objects.create_user(username="report-reader")
    claim = claim_ready_steps(run_id=run.pk)[0]
    generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    with pytest.raises(PermissionDenied):
        get_workflow_report(actor_id=regular.pk, run_id=run.pk, step_id="report")
    asset.project = Project.objects.create(name="Transferred project")
    asset.save(update_fields=["project"])
    with pytest.raises(PermissionDenied):
        get_workflow_report(actor_id=admin.pk, run_id=run.pk, step_id="report")
    asset.project = project
    asset.save(update_fields=["project"])
    project.archived = True
    project.save(update_fields=["archived"])
    with pytest.raises(PermissionDenied):
        get_workflow_report(actor_id=admin.pk, run_id=run.pk, step_id="report")


def test_report_failure_does_not_persist_content_or_mark_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, _, run = _report_run()
    claim = claim_ready_steps(run_id=run.pk)[0]

    def fail_render(*args: object, **kwargs: object) -> bytes:
        raise ReportError("Report rendering failed.")

    monkeypatch.setattr("ciclosec.workflows.report_actions.render_report", fail_render)
    with pytest.raises(ReportError):
        generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
    assert not WorkflowReportArtifact.objects.exists()
    assert not ReportHistoryEntry.objects.exists()
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.RUNNING


@pytest.mark.django_db(transaction=True)
def test_report_uses_the_completed_scan_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", lambda _: None)
    admin = get_user_model().objects.create_superuser(username="scan-report-admin")
    project = Project.objects.create(name="Scan report project")
    asset = Asset.objects.create(name="Web", kind=Asset.Kind.DOMAIN, project=project)
    WebTarget.objects.create(
        asset=asset,
        host="example.com",
        verified_at=timezone.now(),
        verified_until=timezone.now() + timedelta(days=1),
    )
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="scan-report",
        name="Scan report",
        definition={
            "steps": [
                {"id": "scan", "action": "scan", "asset_id": asset.pk},
                {
                    "id": "report",
                    "action": "report",
                    "format": "json",
                    "scan_step": "scan",
                    "depends_on": ["scan"],
                },
            ]
        },
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    scan_claim = claim_ready_steps(run_id=run.pk)[0]
    scan_id = start_scan_step(run_id=run.pk, step_id="scan", token=scan_claim.token).scan_id
    assert claim_ready_steps(run_id=run.pk) == []
    ScanRun.objects.filter(pk=scan_id).update(status=ScanRun.Status.SUCCEEDED)
    reconcile_scan_step(run_id=run.pk, step_id="scan", token=scan_claim.token)
    report_claim = claim_ready_steps(run_id=run.pk)[0]
    generate_report_step(run_id=run.pk, step_id="report", token=report_claim.token)
    result = get_workflow_report(actor_id=admin.pk, run_id=run.pk, step_id="report")
    assert b'"scan_id": %d' % scan_id in result.content


@pytest.mark.django_db(transaction=True)
def test_concurrent_report_generation_writes_once() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL row locking is required.")
    _, _, _, run = _report_run()
    claim = claim_ready_steps(run_id=run.pk)[0]
    barrier = Barrier(2)

    def generate() -> str:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            try:
                generate_report_step(run_id=run.pk, step_id="report", token=claim.token)
            except ValidationError:
                return "stale"
            return "generated"
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: generate(), range(2)))
    assert sorted(outcomes) == ["generated", "stale"]
    assert WorkflowReportArtifact.objects.count() == 1
    assert ReportHistoryEntry.objects.filter(channel="workflow").count() == 1
