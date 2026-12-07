from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, Thread
from time import monotonic, sleep
from uuid import uuid4

import pytest
from celery.exceptions import Retry
from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection, connections
from kombu.exceptions import OperationalError

from ciclosec.assets.models import Project
from ciclosec.intelligence import coordination, tasks
from ciclosec.intelligence.manual_sync_service import PROVIDER_TASKS, request_manual_sync
from ciclosec.intelligence.models import ManualSyncAuditEntry, ManualSyncRequest
from ciclosec.intelligence.providers import ProviderSyncError, SyncOutcome
from ciclosec.workflows.execution import claim_ready_steps, complete_step, create_run
from ciclosec.workflows.intelligence_actions import (
    reconcile_intelligence_step,
    start_intelligence_step,
)
from ciclosec.workflows.models import WorkflowIntelligenceAttempt, WorkflowRun
from ciclosec.workflows.services import save_workflow

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state", "postgresql"),
]


@pytest.fixture
def postgresql() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Manual intelligence reservations require PostgreSQL.")


def _workflow(
    provider: str | None = "nvd", *, retries: int = 0
) -> tuple[AbstractBaseUser, WorkflowRun]:
    admin = get_user_model().objects.create_superuser(username="intelligence-admin")
    project = Project.objects.create(name="Intelligence project")
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="intelligence",
        name="Intelligence",
        definition={
            "steps": [
                {
                    "id": "sync",
                    "action": "sync_intelligence",
                    "provider": provider,
                    "retries": retries,
                }
            ]
        },
    )
    return admin, create_run(actor_id=admin.pk, workflow_id=workflow.pk)


def test_workflow_intelligence_waits_for_confirmed_success_and_deduplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow()
    sent: list[str] = []
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda *, task_id: sent.append(task_id))
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        start_intelligence_step(run_id=run.pk, step_id="sync", token=uuid4())
    first = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    second = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert first == second
    assert first.status == "queued"
    assert len(sent) == 1
    request = ManualSyncRequest.objects.get(pk=first.reservation_id)
    assert ManualSyncAuditEntry.objects.filter(
        reservation=request, channel="workflow", outcome="reserved"
    ).exists()
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="sync", token=claim.token, outcome="succeeded")
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
    request.status = ManualSyncRequest.Status.SUCCEEDED
    request.save(update_fields=["status"])
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


def test_uncertain_publication_never_repeats_and_late_success_can_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow()
    sent: list[str] = []

    def fail(*, task_id: str) -> None:
        sent.append(task_id)
        raise OperationalError("private broker details")

    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", fail)
    claim = claim_ready_steps(run_id=run.pk)[0]
    result = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert result.status == "uncertain"
    assert "private" not in repr(result)
    assert start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == result
    assert len(sent) == 1
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
    ManualSyncRequest.objects.filter(pk=result.reservation_id).update(status="succeeded")
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )


def test_all_providers_wait_for_every_reservation(monkeypatch: pytest.MonkeyPatch) -> None:
    _, run = _workflow(None)
    sent: list[str] = []
    for task in PROVIDER_TASKS.values():
        monkeypatch.setattr(task, "apply_async", lambda **kwargs: sent.append(kwargs["task_id"]))
    claim = claim_ready_steps(run_id=run.pk)[0]
    submissions = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert isinstance(submissions, tuple)
    assert len(submissions) == len(PROVIDER_TASKS) == len(sent)
    assert start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == submissions
    requests = list(ManualSyncRequest.objects.order_by("pk"))
    ManualSyncRequest.objects.exclude(pk=requests[-1].pk).update(status="succeeded")
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
    ManualSyncRequest.objects.filter(pk=requests[-1].pk).update(status="succeeded")
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


@pytest.mark.parametrize(
    ("provider", "task_name", "sync_name"),
    [("osv", "sync_osv_task", "sync_osv"), ("epss", "sync_epss_task", "sync_epss")],
)
def test_workflow_waits_for_every_intelligence_batch(
    provider: str, task_name: str, sync_name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, run = _workflow(provider)
    task = getattr(tasks, task_name)
    deliveries: list[dict[str, object]] = []
    monkeypatch.setattr(task, "apply_async", lambda **kwargs: deliveries.append(kwargs))
    outcomes = iter(
        [
            SyncOutcome(provider, "partial", 1, continue_bootstrap=True),
            SyncOutcome(provider, "succeeded", 1, coverage_complete=True),
        ]
    )
    monkeypatch.setattr(tasks, sync_name, lambda: next(outcomes))
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    task.apply(task_id=str(request.task_id), throw=True)
    assert len(deliveries) == 2
    assert task.apply(task_id=str(request.task_id), throw=True).result["status"] == "failed"
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
    child = deliveries[-1]
    task.apply(task_id=child["task_id"], kwargs=child.get("kwargs", {}), throw=True)
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


def test_chained_workflow_continuation_rechecks_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, run = _workflow("osv")
    deliveries: list[dict[str, object]] = []
    monkeypatch.setattr(
        tasks.sync_osv_task, "apply_async", lambda **kwargs: deliveries.append(kwargs)
    )
    monkeypatch.setattr(
        tasks, "sync_osv", lambda: SyncOutcome("osv", "partial", 1, continue_bootstrap=True)
    )
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    tasks.sync_osv_task.apply(task_id=str(request.task_id), throw=True)
    admin.is_active = False
    admin.save(update_fields=["is_active"])

    def unexpected_sync() -> None:
        pytest.fail("The continuation started after authorization was revoked")

    monkeypatch.setattr(tasks, "sync_osv", unexpected_sync)
    child = deliveries[-1]
    result = tasks.sync_osv_task.apply(
        task_id=child["task_id"], kwargs=child.get("kwargs", {}), throw=True
    ).result
    assert result["status"] == "failed"
    request.refresh_from_db()
    assert request.delivery_error == "workflow_authorization_revoked"


@pytest.mark.parametrize("provider", ["debian_osv", "ubuntu_osv", "redhat_osv", "alpine_osv"])
def test_distribution_continuations_are_tracked(
    provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, run = _workflow(provider)
    task = PROVIDER_TASKS[provider]
    deliveries: list[dict[str, object]] = []
    monkeypatch.setattr(task, "apply_async", lambda **kwargs: deliveries.append(kwargs))
    outcomes = iter(
        [
            SyncOutcome(provider, "partial", 1, continue_bootstrap=True),
            SyncOutcome(provider, "succeeded", 1, coverage_complete=True),
        ]
    )
    monkeypatch.setattr(tasks, "sync_distribution_osv", lambda name: next(outcomes))
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert not isinstance(submission, tuple)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    task.apply(task_id=str(request.task_id), throw=True)
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
    child = deliveries[-1]
    task.apply(task_id=child["task_id"], kwargs=child["kwargs"], throw=True)
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


def test_untracked_existing_chained_sync_is_not_adopted(monkeypatch: pytest.MonkeyPatch) -> None:
    _, run = _workflow("osv", retries=0)
    staff = get_user_model().objects.create_user(username="manual-operator", is_staff=True)
    sent: list[str] = []
    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", lambda **kw: sent.append(kw["task_id"]))
    request_manual_sync(actor=staff, confirm=True, provider="osv")
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert not isinstance(submission, tuple)
    assert submission.duplicate and submission.status == "conflict"
    assert len(sent) == 1
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.FAILED


def test_continuation_retry_is_tracked_on_the_original_reservation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow("osv")
    deliveries: list[dict[str, object]] = []
    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", lambda **kw: deliveries.append(kw))
    outcomes = iter(
        [
            SyncOutcome("osv", "partial", 1, continue_bootstrap=True),
            ProviderSyncError("temporary"),
            SyncOutcome("osv", "succeeded", 1, coverage_complete=True),
        ]
    )

    def sync() -> SyncOutcome:
        outcome = next(outcomes)
        if isinstance(outcome, ProviderSyncError):
            raise outcome
        return outcome

    monkeypatch.setattr(tasks, "sync_osv", sync)
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.sync_osv_task, "retry", lambda **kw: Retry())
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert not isinstance(submission, tuple)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    tasks.sync_osv_task.apply(task_id=str(request.task_id), throw=True)
    child = deliveries[-1]
    with pytest.raises(Retry):
        tasks.sync_osv_task.apply(task_id=child["task_id"], kwargs=child["kwargs"], throw=True)
    request.refresh_from_db()
    assert request.status == "retrying" and request.attempt == 1
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
    tasks.sync_osv_task.apply(
        task_id=child["task_id"], kwargs=child["kwargs"], retries=1, throw=True
    )
    request.refresh_from_db()
    assert request.status == "succeeded"
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )


def test_all_provider_failure_does_not_repeat_successful_providers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow(None, retries=1)
    sent: list[str] = []
    for task in PROVIDER_TASKS.values():
        monkeypatch.setattr(task, "apply_async", lambda **kw: sent.append(kw["task_id"]))
    claim = claim_ready_steps(run_id=run.pk)[0]
    start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    ManualSyncRequest.objects.update(status="succeeded")
    ManualSyncRequest.objects.filter(provider="epss").update(status="failed")
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == "failed"
    assert len(sent) == len(PROVIDER_TASKS)


def test_unconfirmed_continuation_is_not_republished(monkeypatch: pytest.MonkeyPatch) -> None:
    _, run = _workflow("osv")
    deliveries: list[dict[str, object]] = []
    callbacks = []
    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", lambda **kw: deliveries.append(kw))
    monkeypatch.setattr(
        tasks, "sync_osv", lambda: SyncOutcome("osv", "partial", 1, continue_bootstrap=True)
    )
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert not isinstance(submission, tuple)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    monkeypatch.setattr(
        "ciclosec.intelligence.coordination.transaction.on_commit", callbacks.append
    )
    tasks.sync_osv_task.apply(task_id=str(request.task_id), throw=True)
    request.refresh_from_db()
    assert request.delivery_error == "followup_delivery_pending"
    assert len(callbacks) == 1 and len(deliveries) == 1
    start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert len(deliveries) == 1
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )

    def fail(**kwargs: object) -> None:
        raise OperationalError("private broker details")

    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", fail)
    callbacks[0]()
    request.refresh_from_db()
    assert request.delivery_error == "followup_delivery_uncertain"
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )


def test_authorization_is_checked_after_provider_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    admin, run = _workflow("osv")
    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", lambda **kw: None)
    monkeypatch.setattr(tasks, "sync_osv", lambda: pytest.fail("Revoked delivery executed"))
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert not isinstance(submission, tuple)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    started = Event()
    results: list[object] = []
    errors: list[Exception] = []

    def worker() -> None:
        close_old_connections()
        try:
            started.set()
            results.append(
                tasks.sync_osv_task.apply(task_id=str(request.task_id), throw=True).result
            )
        except Exception as error:
            errors.append(error)
        finally:
            connections.close_all()

    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_lock(%s, %s)", [coordination.LOCK_NAMESPACE, 2])
    thread = Thread(target=worker)
    try:
        thread.start()
        assert started.wait(10)
        deadline = monotonic() + 10
        waiting = False
        while monotonic() < deadline:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' "
                    "AND classid=%s AND objid=%s AND NOT granted)",
                    [coordination.LOCK_NAMESPACE, 2],
                )
                waiting = cursor.fetchone()[0]
            if waiting:
                break
            sleep(0.05)
        assert waiting
        admin.is_active = False
        admin.save(update_fields=["is_active"])
    finally:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_unlock(%s, %s)", [coordination.LOCK_NAMESPACE, 2])
        thread.join(15)
    assert not thread.is_alive()
    assert not errors
    assert results == [{"provider": "osv", "status": "failed"}]


def test_late_publication_failure_cannot_overwrite_a_completed_continuation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow("osv")
    deliveries: list[dict[str, object]] = []

    def publish(**kwargs: object) -> None:
        deliveries.append(kwargs)
        if len(deliveries) == 2:
            tasks.sync_osv_task.apply(
                task_id=kwargs["task_id"], kwargs=kwargs["kwargs"], throw=True
            )
            raise OperationalError("ambiguous broker confirmation")

    monkeypatch.setattr(tasks.sync_osv_task, "apply_async", publish)
    outcomes = iter(
        [
            SyncOutcome("osv", "partial", 1, continue_bootstrap=True),
            SyncOutcome("osv", "succeeded", 1, coverage_complete=True),
        ]
    )
    monkeypatch.setattr(tasks, "sync_osv", lambda: next(outcomes))
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert not isinstance(submission, tuple)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    tasks.sync_osv_task.apply(task_id=str(request.task_id), throw=True)
    request.refresh_from_db()
    assert request.status == "succeeded"
    assert request.delivery_error == "followup_delivery_uncertain"
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.UNCERTAIN


def test_worker_does_not_sync_after_requester_is_deactivated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, run = _workflow()
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda **kwargs: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    result = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    request = ManualSyncRequest.objects.get(pk=result.reservation_id)
    admin.is_active = False
    admin.save(update_fields=["is_active"])

    def unexpected_sync() -> None:
        pytest.fail("A workflow provider was called after authorization was revoked")

    monkeypatch.setattr(tasks, "sync_nvd", unexpected_sync)
    outcome = tasks.sync_nvd_task.apply(task_id=str(request.task_id), throw=True).result
    assert outcome["status"] == "failed"
    request.refresh_from_db()
    assert request.status == ManualSyncRequest.Status.UNCERTAIN
    assert request.delivery_error == "workflow_authorization_revoked"
    with pytest.raises(PermissionDenied):
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)


def test_existing_manual_sync_is_observed_but_not_republished(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, run = _workflow()
    staff = get_user_model().objects.create_user(username="manual-operator", is_staff=True)
    sent: list[str] = []
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda *, task_id: sent.append(task_id))
    request_manual_sync(actor=staff, confirm=True, provider="nvd")
    claim = claim_ready_steps(run_id=run.pk)[0]
    result = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert result.duplicate
    assert len(sent) == 1
    admin.is_active = False
    admin.save(update_fields=["is_active"])
    from ciclosec.workflows.intelligence_actions import authorize_intelligence_task

    assert authorize_intelligence_task(str(ManualSyncRequest.objects.get().task_id))


def test_real_provider_task_records_success_before_flow_advances(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow()
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda **kwargs: None)
    monkeypatch.setattr(
        tasks,
        "sync_nvd",
        lambda: SyncOutcome(provider="nvd", status="succeeded", records_processed=1),
    )
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(tasks.reevaluate_security_policies_task, "delay", lambda: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    request = ManualSyncRequest.objects.get(pk=submission.reservation_id)
    result = tasks.sync_nvd_task.apply(task_id=str(request.task_id), throw=True).result
    assert result["status"] == "succeeded"
    request.refresh_from_db()
    assert request.status == ManualSyncRequest.Status.SUCCEEDED
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "completed"
    )
    run.refresh_from_db()
    assert run.status == WorkflowRun.Status.SUCCEEDED


@pytest.mark.parametrize(
    ("status", "delivery_error", "result", "run_status"),
    [
        ("partial", "", "completed", "failed"),
        ("succeeded", "followup_delivery_pending", "waiting", "running"),
        ("succeeded", "followup_delivery_uncertain", "completed", "uncertain"),
    ],
)
def test_partial_or_uncertain_followup_does_not_report_success(
    status: str,
    delivery_error: str,
    result: str,
    run_status: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow()
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda **kwargs: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    ManualSyncRequest.objects.filter(pk=submission.reservation_id).update(
        status=status, delivery_error=delivery_error
    )
    assert reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == result
    run.refresh_from_db()
    assert run.status == run_status


def test_concurrent_intelligence_start_reserves_and_publishes_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow()
    sent: list[str] = []
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda *, task_id: sent.append(task_id))
    claim = claim_ready_steps(run_id=run.pk)[0]
    barrier = Barrier(2)

    def start() -> int | None:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return start_intelligence_step(
                run_id=run.pk, step_id="sync", token=claim.token
            ).reservation_id
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        ids = list(pool.map(lambda _: start(), range(2)))
    assert len(set(ids)) == 1
    assert len(sent) == 1
    assert WorkflowIntelligenceAttempt.objects.count() == 1


def test_confirmed_failure_retries_with_a_new_audited_reservation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow(retries=1)
    sent: list[str] = []
    monkeypatch.setattr(tasks.sync_nvd_task, "apply_async", lambda *, task_id: sent.append(task_id))
    first = claim_ready_steps(run_id=run.pk)[0]
    submission = start_intelligence_step(run_id=run.pk, step_id="sync", token=first.token)
    ManualSyncRequest.objects.filter(pk=submission.reservation_id).update(status="failed")
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=first.token) == "retrying"
    )
    second = claim_ready_steps(run_id=run.pk)[0]
    retried = start_intelligence_step(run_id=run.pk, step_id="sync", token=second.token)
    assert retried.reservation_id != submission.reservation_id
    assert len(sent) == 2
    assert ManualSyncAuditEntry.objects.filter(channel="workflow").count() == 2


def test_interrupted_publication_never_automatically_replays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run = _workflow()
    calls: list[int] = []

    def interrupted(reservations: object) -> None:
        calls.append(1)
        raise RuntimeError("Publication interrupted")

    monkeypatch.setattr(
        "ciclosec.workflows.intelligence_actions._dispatch_manual_sync", interrupted
    )
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(RuntimeError, match="Publication interrupted"):
        start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    result = start_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token)
    assert result.status == "dispatching"
    assert calls == [1]
    assert (
        reconcile_intelligence_step(run_id=run.pk, step_id="sync", token=claim.token) == "waiting"
    )
