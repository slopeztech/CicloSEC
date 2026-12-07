from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Literal
from uuid import uuid4

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection, connections

from ciclosec.assets.models import Asset, Project
from ciclosec.intelligence.models import ManualSyncRequest
from ciclosec.workflows.execution import (
    StepClaim,
    claim_ready_steps,
    complete_step,
    create_run,
    mark_step_uncertain,
)
from ciclosec.workflows.intelligence_actions import reconcile_intelligence_step
from ciclosec.workflows.models import (
    Workflow,
    WorkflowIntelligenceAttempt,
    WorkflowRun,
    WorkflowStepRun,
)
from ciclosec.workflows.services import save_workflow


def _workflow(steps: list[dict[str, object]]) -> tuple[AbstractBaseUser, Workflow]:
    admin = get_user_model().objects.create_superuser(username="execution-admin")
    project = Project.objects.create(name="Execution project")
    steps = [
        {"provider": "nvd", **step} if step.get("action") == "sync_intelligence" else step
        for step in steps
    ]
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="execution",
        name="Execution",
        definition={"steps": steps},
    )
    return admin, workflow


def _finish_observed(
    run: WorkflowRun, claim: StepClaim, outcome: Literal["succeeded", "failed", "uncertain"]
) -> None:
    state = run.steps.get(step_id=claim.step_id)
    reservation = ManualSyncRequest.objects.create(
        provider="nvd",
        task_id=uuid4(),
        status="failed" if outcome == "failed" else "succeeded",
        delivery_error="followup_delivery_uncertain" if outcome == "uncertain" else "",
    )
    WorkflowIntelligenceAttempt.objects.create(
        step=state, number=state.attempts, provider="nvd", reservation=reservation
    )
    reconcile_intelligence_step(run_id=run.pk, step_id=claim.step_id, token=claim.token)


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("outcome", ["succeeded", "retryable_failure", "uncertain"])
def test_unreserved_intelligence_cannot_claim_an_unobserved_result(
    outcome: Literal["succeeded", "retryable_failure", "uncertain"],
) -> None:
    admin, workflow = _workflow([{"id": "a", "action": "sync_intelligence", "retries": 1}])
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="a", token=claim.token, outcome=outcome)
    state = run.steps.get(step_id="a")
    assert state.status == WorkflowStepRun.Status.RUNNING
    assert state.claim_token == claim.token


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_reserved_intelligence_cannot_be_failed_without_reconciliation() -> None:
    admin, workflow = _workflow([{"id": "a", "action": "sync_intelligence", "provider": "nvd"}])
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    state = run.steps.get(step_id="a")
    reservation = ManualSyncRequest.objects.create(
        provider="nvd", task_id=uuid4(), status=ManualSyncRequest.Status.QUEUED
    )
    WorkflowIntelligenceAttempt.objects.create(
        step=state, number=state.attempts, provider="nvd", reservation=reservation
    )
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="a", token=claim.token, outcome="failed")
    assert reconcile_intelligence_step(run_id=run.pk, step_id="a", token=claim.token) == "waiting"


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_parallel_claims_wait_for_dependencies_and_ignore_duplicate_completion() -> None:
    admin, workflow = _workflow(
        [
            {"id": "a", "action": "sync_intelligence"},
            {"id": "b", "action": "sync_intelligence"},
            {"id": "c", "action": "sync_intelligence", "depends_on": ["a", "b"]},
        ]
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claims = claim_ready_steps(run_id=run.pk, limit=2)
    assert [claim.step_id for claim in claims] == ["a", "b"]
    assert claim_ready_steps(run_id=run.pk, limit=2) == []
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="a", token=claims[0].token, outcome="succeeded")
    _finish_observed(run, claims[0], "succeeded")
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="a", token=claims[0].token, outcome="succeeded")
    assert claim_ready_steps(run_id=run.pk) == []
    _finish_observed(run, claims[1], "succeeded")
    last = claim_ready_steps(run_id=run.pk)[0]
    assert last.step_id == "c"
    _finish_observed(run, last, "succeeded")
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED
    assert run.finished_at is not None


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_failure_condition_and_skipped_dependencies() -> None:
    admin, workflow = _workflow(
        [
            {"id": "a", "action": "sync_intelligence", "continue_on_error": True},
            {
                "id": "failure",
                "action": "sync_intelligence",
                "depends_on": ["a"],
                "condition": {"step": "a", "status": "failed"},
            },
            {
                "id": "success",
                "action": "sync_intelligence",
                "depends_on": ["a"],
                "condition": {"step": "a", "status": "succeeded"},
            },
            {"id": "after_skip", "action": "sync_intelligence", "depends_on": ["success"]},
        ]
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    first = claim_ready_steps(run_id=run.pk)[0]
    complete_step(run_id=run.pk, step_id="a", token=first.token, outcome="failed")
    claim = claim_ready_steps(run_id=run.pk)[0]
    assert claim.step_id == "failure"
    _finish_observed(run, claim, "succeeded")
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.FAILED
    assert set(
        run.steps.filter(status=WorkflowStepRun.Status.SKIPPED).values_list("step_id", flat=True)
    ) == {
        "success",
        "after_skip",
    }


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_retry_limit_and_uncertain_delivery_do_not_replay() -> None:
    admin, workflow = _workflow([{"id": "a", "action": "sync_intelligence", "retries": 1}])
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    first = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="a", token=uuid4(), outcome="failed")
    _finish_observed(run, first, "failed")
    second = claim_ready_steps(run_id=run.pk)[0]
    assert second.token != first.token
    _finish_observed(run, second, "failed")
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.FAILED
    assert run.steps.get().attempts == 2
    assert claim_ready_steps(run_id=run.pk) == []

    uncertain = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=uncertain.pk)[0]
    _finish_observed(uncertain, claim, "uncertain")
    uncertain.refresh_from_db()
    assert uncertain.status == WorkflowRun.Status.UNCERTAIN
    assert claim_ready_steps(run_id=uncertain.pk) == []


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_stopping_after_failure_waits_for_other_claimed_work() -> None:
    admin, workflow = _workflow(
        [
            {"id": "a", "action": "sync_intelligence"},
            {"id": "b", "action": "sync_intelligence"},
            {"id": "c", "action": "sync_intelligence"},
        ]
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    first, second = claim_ready_steps(run_id=run.pk, limit=2)
    complete_step(run_id=run.pk, step_id="a", token=first.token, outcome="failed")
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.RUNNING
    assert run.steps.get(step_id="c").status == WorkflowStepRun.Status.SKIPPED
    assert claim_ready_steps(run_id=run.pk) == []
    _finish_observed(run, second, "succeeded")
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.FAILED


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_lost_claim_can_be_stopped_without_repeating_external_effects() -> None:
    admin, workflow = _workflow(
        [
            {"id": "a", "action": "sync_intelligence", "retries": 3},
            {"id": "b", "action": "sync_intelligence", "depends_on": ["a"]},
        ]
    )
    regular = get_user_model().objects.create_user(username="recovery-reader")
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(PermissionDenied):
        mark_step_uncertain(actor_id=regular.pk, run_id=run.pk, step_id="a")
    mark_step_uncertain(actor_id=admin.pk, run_id=run.pk, step_id="a")
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="a", token=claim.token, outcome="succeeded")
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.UNCERTAIN
    assert run.steps.get(step_id="b").status == WorkflowStepRun.Status.SKIPPED
    assert claim_ready_steps(run_id=run.pk) == []


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_run_revalidates_current_scope_and_administrator() -> None:
    admin = get_user_model().objects.create_superuser(username="run-admin")
    regular = get_user_model().objects.create_user(username="run-reader")
    project = Project.objects.create(name="Current scope")
    other = Project.objects.create(name="Other scope")
    asset = Asset.objects.create(name="Asset", kind=Asset.Kind.REPOSITORY, project=project)
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="scoped",
        name="Scoped",
        definition={"steps": [{"id": "scan", "action": "scan", "asset_id": asset.pk}]},
    )
    with pytest.raises(PermissionDenied):
        create_run(actor_id=regular.pk, workflow_id=workflow.pk)
    asset.project = other
    asset.save(update_fields=["project"])
    with pytest.raises(ValidationError):
        create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    assert not WorkflowRun.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_postgres_concurrent_claims_do_not_duplicate_a_step() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL row locking is required.")
    admin, workflow = _workflow([{"id": "a", "action": "sync_intelligence"}])
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    barrier = Barrier(2)

    def claim() -> int:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return len(claim_ready_steps(run_id=run.pk))
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: claim(), range(2)))
    assert sorted(results) == [0, 1]
