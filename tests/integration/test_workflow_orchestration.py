from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model

from ciclosec.assets.models import Asset, Project
from ciclosec.project.celery import build_beat_schedule
from ciclosec.scans.services import ScanQueueFullError
from ciclosec.workflows.execution import claim_ready_steps, create_run
from ciclosec.workflows.models import WorkflowReportArtifact, WorkflowRun, WorkflowStepRun
from ciclosec.workflows.orchestration import process_running_workflows, process_workflow_run
from ciclosec.workflows.services import save_workflow
from ciclosec.workflows.tasks import process_running_workflows_task

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state"),
]


def _report_workflow() -> tuple[WorkflowRun, int]:
    admin = get_user_model().objects.create_superuser(username="workflow-orchestrator")
    project = Project.objects.create(name="Workflow orchestration")
    asset = Asset.objects.create(name="Asset", kind=Asset.Kind.REPOSITORY, project=project)
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="orchestration",
        name="Orchestration",
        definition={
            "steps": [
                {"id": "first", "action": "report", "asset_id": asset.pk, "format": "json"},
                {
                    "id": "second",
                    "action": "report",
                    "asset_id": asset.pk,
                    "format": "json",
                    "depends_on": ["first"],
                },
            ]
        },
    )
    return create_run(actor_id=admin.pk, workflow_id=workflow.pk), admin.pk


def test_periodic_processing_recovers_claims_and_advances_dependencies() -> None:
    run, _ = _report_workflow()
    claim_ready_steps(run_id=run.pk)
    assert process_running_workflows() == 1
    assert run.steps.get(step_id="first").status == WorkflowStepRun.Status.SUCCEEDED
    assert run.steps.get(step_id="second").status == WorkflowStepRun.Status.SUCCEEDED
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED
    process_workflow_run(run.pk)
    assert WorkflowReportArtifact.objects.filter(step__run=run).count() == 2
    assert process_running_workflows() == 0


def test_revoked_administrator_stops_unstarted_work() -> None:
    run, admin_id = _report_workflow()
    get_user_model().objects.filter(pk=admin_id).update(is_active=False)
    process_workflow_run(run.pk)
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.FAILED
    assert not WorkflowReportArtifact.objects.exists()
    assert run.steps.get(step_id="second").status == WorkflowStepRun.Status.SKIPPED


def test_workflow_processor_is_scheduled() -> None:
    entry = build_beat_schedule(settings.CICLOSEC_CONFIG)["process-running-workflows"]
    assert entry["task"] == process_running_workflows_task.name
    assert entry["schedule"] == timedelta(minutes=1)


def test_full_scan_queue_keeps_claim_without_creating_a_reservation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_superuser(username="queue-admin")
    project = Project.objects.create(name="Queue project")
    asset = Asset.objects.create(name="Asset", kind=Asset.Kind.DOMAIN, project=project)
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="queue",
        name="Queue",
        definition={"steps": [{"id": "scan", "action": "scan", "asset_id": asset.pk}]},
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)

    def full_queue(**kwargs: object) -> None:
        raise ScanQueueFullError("queue full")

    monkeypatch.setattr("ciclosec.workflows.orchestration.start_scan_step", full_queue)
    process_workflow_run(run.pk)
    step = run.steps.get()
    assert step.status == WorkflowStepRun.Status.RUNNING
    assert step.attempts == 1
    assert not step.scan_attempts.exists()
    process_workflow_run(run.pk)
    step.refresh_from_db()
    assert step.status == WorkflowStepRun.Status.RUNNING
    assert step.attempts == 1
