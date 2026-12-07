import json
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from ciclosec.assets.models import Asset, CIIdentity, Project
from ciclosec.workflows.execution import claim_ready_steps, create_run
from ciclosec.workflows.models import Workflow, WorkflowApproval, WorkflowRun, WorkflowVersion
from ciclosec.workflows.orchestration import process_workflow_run
from ciclosec.workflows.services import save_workflow

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


def _data() -> tuple[object, Project, Asset, dict[str, object]]:
    admin = get_user_model().objects.create_superuser(username="workflow-ui")
    project = Project.objects.create(name="UI project")
    asset = Asset.objects.create(name="UI asset", kind=Asset.Kind.REPOSITORY, project=project)
    definition = {
        "steps": [{"id": "report", "action": "report", "asset_id": asset.pk, "format": "json"}]
    }
    return admin, project, asset, definition


def test_admin_creates_runs_and_downloads_report(client: Client) -> None:
    admin, project, _, definition = _data()
    client.force_login(admin)
    response = client.get(reverse("workflow-create"))
    assert response.status_code == 200
    response = client.post(
        reverse("workflow-create"),
        {
            "name": "UI flow",
            "alias": "ui-flow",
            "project": project.pk,
            "definition": json.dumps(definition),
        },
    )
    assert response.status_code == 302
    workflow = Workflow.objects.get()
    response = client.post(
        reverse("workflow-run", args=[workflow.pk]), {"confirm": "on", "revision": 1}
    )
    assert response.status_code == 302
    run = WorkflowRun.objects.get()
    process_workflow_run(run.pk)
    response = client.get(reverse("workflows"))
    assert response.status_code == 200
    assert b"ui-flow" in response.content
    response = client.get(reverse("workflow-report", args=[run.pk, "report"]))
    assert response.status_code == 200
    assert response["Content-Disposition"] == f'attachment; filename="flujo-{run.pk}.json"'
    assert response["Cache-Control"].startswith("max-age=0")


@pytest.mark.parametrize("provider", ["osv", "epss", "debian_osv", None])
def test_editor_accepts_intelligence_providers(client: Client, provider: str | None) -> None:
    admin, project, _, _ = _data()
    client.force_login(admin)
    html = client.get(reverse("workflow-create")).content.decode()
    for option in ("osv", "epss", "debian_osv", "ubuntu_osv", "redhat_osv", "alpine_osv", "all"):
        assert f'value="{option}"' in html
    response = client.post(
        reverse("workflow-create"),
        {
            "name": "Intelligence",
            "alias": "intelligence-ui",
            "project": project.pk,
            "definition": json.dumps(
                {"steps": [{"id": "sync", "action": "sync_intelligence", "provider": provider}]}
            ),
        },
    )
    assert response.status_code == 302
    assert Workflow.objects.get().versions.get().definition["steps"][0]["provider"] == provider


def test_live_updates_replace_only_execution_history(client: Client) -> None:
    admin, project, _, definition = _data()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ui-flow",
        name="Flow",
        definition=definition,
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim_ready_steps(run_id=run.pk)
    client.force_login(admin)
    html = client.get(reverse("workflows")).content.decode()
    history = html.split('<section class="panel" id="page-live-content">', 1)[1].split(
        "</section>", 1
    )[0]
    assert reverse("workflow-mark-uncertain", args=[run.pk, "report"]) in history
    assert reverse("workflow-run", args=[workflow.pk]) not in history
    assert reverse("workflow-approve-ci", args=[workflow.pk]) not in history
    assert "web/live-updates.js" in html
    editor = client.get(reverse("workflow-edit", args=[workflow.pk])).content.decode()
    assert "web/live-updates.js" not in editor


def test_admin_can_schedule_and_disable_a_pinned_workflow_version(client: Client) -> None:
    admin, project, _, definition = _data()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="scheduled-ui",
        name="Scheduled UI",
        definition=definition,
    )
    client.force_login(admin)
    html = client.get(reverse("workflows")).content.decode()
    assert "Ejecución recurrente" in html
    response = client.post(
        reverse("workflow-schedule", args=[workflow.pk]),
        {"interval_minutes": 10},
    )
    assert response.status_code == 302
    workflow.refresh_from_db()
    assert workflow.schedule_interval_minutes is None

    response = client.post(
        reverse("workflow-schedule", args=[workflow.pk]),
        {"interval_minutes": 10, "confirm": "on"},
    )
    assert response.status_code == 302
    workflow.refresh_from_db()
    assert workflow.schedule_interval_minutes == 10
    assert workflow.schedule_revision == workflow.revision
    assert workflow.next_scheduled_at is not None

    response = client.post(
        reverse("workflow-schedule", args=[workflow.pk]),
        {"disable_schedule": "1", "confirm": "on"},
    )
    assert response.status_code == 302
    workflow.refresh_from_db()
    assert workflow.schedule_interval_minutes is None
    assert workflow.schedule_revision is None
    assert workflow.next_scheduled_at is None


def test_repository_scan_secret_reference_is_available_in_the_editor(client: Client) -> None:
    admin, project, asset, _ = _data()
    client.force_login(admin)

    response = client.get(reverse("workflow-create"))

    assert response.status_code == 200
    html = response.content.decode()
    assert 'data-field="credential_secret_provider"' in html
    assert 'data-field="credential_secret_name"' in html
    assert f'value="{asset.pk}" data-project="{project.pk}"' in html


def test_dashboard_renders_consistent_version_when_workflow_is_edited(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin, project, _, definition = _data()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ui-flow",
        name="First",
        definition=definition,
    )
    client.force_login(admin)
    original_filter = WorkflowVersion.objects.filter

    def edit_during_version_lookup(*args: object, **kwargs: object) -> object:
        save_workflow(
            actor_id=admin.pk,
            project_id=project.pk,
            workflow_id=workflow.pk,
            alias="ui-flow",
            name="Second",
            definition=definition,
        )
        return original_filter(*args, **kwargs)

    monkeypatch.setattr(WorkflowVersion.objects, "filter", edit_during_version_lookup)
    response = client.get(reverse("workflows"))
    assert response.status_code == 200
    assert "First" in response.content.decode()
    workflow.refresh_from_db()
    assert workflow.revision == 2


def test_stale_edit_and_execution_do_not_use_a_new_revision(client: Client) -> None:
    admin, project, _, definition = _data()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ui-flow",
        name="First",
        definition=definition,
    )
    save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ui-flow",
        name="Second",
        definition=definition,
        workflow_id=workflow.pk,
    )
    client.force_login(admin)
    response = client.post(
        reverse("workflow-edit", args=[workflow.pk]),
        {
            "name": "Stale",
            "alias": "ui-flow",
            "project": project.pk,
            "definition": json.dumps(definition),
            "revision": 1,
        },
    )
    assert response.status_code == 200
    workflow.refresh_from_db()
    assert workflow.name == "Second"
    client.post(reverse("workflow-run", args=[workflow.pk]), {"confirm": "on", "revision": 1})
    assert not WorkflowRun.objects.exists()


def test_workflow_dashboard_rejects_nonadministrators(client: Client) -> None:
    admin, project, _, definition = _data()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ui-flow",
        name="Flow",
        definition=definition,
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    process_workflow_run(run.pk)
    user = get_user_model().objects.create_user(username="ordinary-user", is_staff=True)
    client.force_login(user)
    assert client.get(reverse("workflows")).status_code == 403
    assert client.get(reverse("workflow-edit", args=[workflow.pk])).status_code == 403
    assert client.post(reverse("workflow-run", args=[workflow.pk])).status_code == 403
    assert client.get(reverse("workflow-report", args=[run.pk, "report"])).status_code == 403


def test_admin_approves_ci_and_can_stop_a_lost_claim(client: Client) -> None:
    admin, project, _, definition = _data()
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="ui-flow",
        name="Flow",
        definition=definition,
    )
    identity = CIIdentity.objects.create(
        project=project,
        created_by=admin,
        name="CI",
        secret_sha256="a" * 64,
        expires_at=timezone.now() + timedelta(days=1),
        can_execute_workflows=True,
    )
    client.force_login(admin)
    client.post(
        reverse("workflow-approve-ci", args=[workflow.pk]),
        {"identity": str(identity.pk), "revision": 1, "confirm": "on"},
    )
    assert WorkflowApproval.objects.filter(identity=identity, version__workflow=workflow).exists()
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim_ready_steps(run_id=run.pk)
    url = reverse("workflow-mark-uncertain", args=[run.pk, "report"])
    client.post(url)
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.RUNNING
    client.post(url, {"confirm": "on"})
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.UNCERTAIN
