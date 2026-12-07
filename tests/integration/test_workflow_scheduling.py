import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone

from ciclosec.assets.models import Project
from ciclosec.workflows.execution import create_run
from ciclosec.workflows.models import Workflow, WorkflowRun
from ciclosec.workflows.scheduling import process_due_workflow_schedules
from ciclosec.workflows.services import configure_workflow_schedule, save_workflow

pytestmark = pytest.mark.usefixtures("configuration_state")


def _workflow():
    admin = get_user_model().objects.create_superuser(username="scheduled-workflow-admin")
    project = Project.objects.create(name="Scheduled workflow project")
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="scheduled-workflow",
        name="Scheduled workflow",
        definition={"steps": [{"id": "sync", "action": "sync_intelligence", "provider": "nvd"}]},
    )
    return admin, workflow


@pytest.mark.django_db
def test_due_schedule_creates_only_one_run_for_its_pinned_version():
    admin, workflow = _workflow()
    configure_workflow_schedule(
        actor_id=admin.pk, workflow_id=workflow.pk, interval_minutes=5
    )
    save_workflow(
        actor_id=admin.pk,
        project_id=workflow.project_id,
        alias=workflow.alias,
        name=workflow.name,
        definition={"steps": [{"id": "sync", "action": "sync_intelligence", "provider": "osv"}]},
        workflow_id=workflow.pk,
        expected_revision=1,
    )
    Workflow.objects.filter(pk=workflow.pk).update(
        next_scheduled_at=timezone.now(), last_schedule_status=""
    )

    assert process_due_workflow_schedules() == 1
    run = WorkflowRun.objects.get(channel=WorkflowRun.Channel.SCHEDULED)
    assert run.version.number == 1
    assert run.requested_by_id == admin.pk
    workflow.refresh_from_db()
    assert workflow.schedule_revision == 1
    assert workflow.next_scheduled_at > timezone.now()
    assert workflow.last_schedule_status == "scheduled"
    assert process_due_workflow_schedules() == 0


@pytest.mark.django_db
def test_due_schedule_skips_when_the_same_workflow_is_already_running():
    admin, workflow = _workflow()
    configure_workflow_schedule(
        actor_id=admin.pk, workflow_id=workflow.pk, interval_minutes=5
    )
    create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    Workflow.objects.filter(pk=workflow.pk).update(next_scheduled_at=timezone.now())

    assert process_due_workflow_schedules() == 0
    workflow.refresh_from_db()
    assert workflow.last_schedule_status == "overlap_skipped"
    assert not WorkflowRun.objects.filter(channel=WorkflowRun.Channel.SCHEDULED).exists()
    assert workflow.next_scheduled_at > timezone.now()
