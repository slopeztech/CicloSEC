import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from django.conf import settings
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection, connections
from django.utils import timezone
from kombu.exceptions import OperationalError

from ciclosec.assets.models import Asset, Project, Repository, WebTarget
from ciclosec.scanners import github, web_scans
from ciclosec.scanners import services as scanner_services
from ciclosec.scanners.process import ProcessResult
from ciclosec.scanners.web_probes import ProbeCheck, ProbeResult
from ciclosec.scans.models import ScanRun
from ciclosec.workflows.execution import (
    claim_ready_steps,
    complete_step,
    create_run,
    mark_step_uncertain,
)
from ciclosec.workflows.models import WorkflowRun, WorkflowScanAttempt, WorkflowStepRun
from ciclosec.workflows.scan_actions import reconcile_scan_step, start_scan_step
from ciclosec.workflows.services import save_workflow

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("configuration_state"),
]


@pytest.fixture
def workflow_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[AbstractBaseUser, Project, Asset, WorkflowRun]:
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    admin = get_user_model().objects.create_superuser(username="workflow-scan-admin")
    project = Project.objects.create(name="Workflow scan project")
    asset = Asset.objects.create(name="Synthetic web", kind=Asset.Kind.WEB_SERVICE, project=project)
    WebTarget.objects.create(
        asset=asset,
        host="example.com",
        scheme="https",
        port=443,
        path_scope="/app",
        verified_at=timezone.now(),
        verified_until=timezone.now() + timedelta(days=1),
        verified_method=WebTarget.Method.DNS,
    )
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="scan-action",
        name="Scan action",
        definition={
            "steps": [
                {"id": "scan", "action": "scan", "asset_id": asset.pk, "retries": 1},
                {
                    "id": "after",
                    "action": "sync_intelligence",
                    "depends_on": ["scan"],
                },
            ]
        },
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    return admin, project, asset, run


def test_scan_waits_for_real_scanner_result_and_dispatches_once(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, _, run = workflow_scan
    dispatched: list[int] = []
    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", dispatched.append)

    def fake_probe(**kwargs: object) -> ProbeResult:
        with kwargs["authorize"]():
            pass
        return ProbeResult(checks={"http": ProbeCheck("available", {"status": 200})})

    monkeypatch.setattr(web_scans, "probe_target", fake_probe)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_scan_step(run_id=run.pk, step_id="scan", token=claim.token)
    scan_id = submission.scan_id
    assert submission.delivery == "accepted"
    assert start_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == submission
    assert dispatched == [scan_id]
    assert WorkflowScanAttempt.objects.get(step__run=run, number=1).scan_id == scan_id
    assert LogEntry.objects.filter(
        object_id=str(scan_id), change_message="Requested scan via workflow"
    ).exists()
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == "waiting"
    assert claim_ready_steps(run_id=run.pk) == []
    with pytest.raises(ValidationError):
        complete_step(run_id=run.pk, step_id="scan", token=claim.token, outcome="succeeded")

    assert web_scans.scan_registered_web_target(scan_id).status == ScanRun.Status.SUCCEEDED
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == "completed"
    assert claim_ready_steps(run_id=run.pk)[0].step_id == "after"


def test_repository_scan_injects_workflow_secret_only_into_worker_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.scanning.execution, "enable_checkov", False
    )
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.scanning.execution,
        "allow_repository_scanners_with_network",
        True,
    )
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.workflow_secrets,
        "allowed_environment_names",
        ["WORKFLOW_GITHUB_TOKEN"],
    )
    monkeypatch.setenv("WORKFLOW_GITHUB_TOKEN", "worker-only-token-value")
    admin = get_user_model().objects.create_superuser(username="repository-secret-admin")
    project = Project.objects.create(name="Repository secret project")
    asset = Asset.objects.create(
        name="Private repository", kind=Asset.Kind.REPOSITORY, project=project
    )
    Repository.objects.create(
        asset=asset,
        owner="example",
        repository_name="private",
        credential_env="TEST_GITHUB_TOKEN",
    )
    workflow = save_workflow(
        actor_id=admin.pk,
        project_id=project.pk,
        alias="repository-secret",
        name="Repository secret",
        definition={
            "steps": [
                {
                    "id": "scan",
                    "action": "scan",
                    "asset_id": asset.pk,
                    "credential_secret_provider": "environment",
                    "credential_secret_name": "WORKFLOW_GITHUB_TOKEN",
                }
            ]
        },
    )
    run = create_run(actor_id=admin.pk, workflow_id=workflow.pk)
    claim = claim_ready_steps(run_id=run.pk)[0]
    dispatched: list[int] = []
    monkeypatch.setattr(
        "ciclosec.scanners.tasks.scan_repository_task.delay", dispatched.append
    )
    scan_id = start_scan_step(run_id=run.pk, step_id="scan", token=claim.token).scan_id
    sbom = json.loads(
        (
            Path(__file__).parents[1]
            / "fixtures"
            / "sbom"
            / "cyclonedx-1.7.json"
        ).read_text(encoding="utf-8")
    )
    checkout_tokens: list[str] = []
    dependabot_tokens: list[str] = []

    def checkout(
        owner: str, repository: str, ref: str, token: str, root: Path
    ) -> github.RepositoryCheckout:
        assert (owner, repository, ref) == ("example", "private", "main")
        checkout_tokens.append(token)
        return github.RepositoryCheckout(root, "a" * 64, "b" * 40)

    monkeypatch.setattr(scanner_services, "checkout_github_repository", checkout)
    monkeypatch.setattr(
        scanner_services,
        "list_dependabot_alerts",
        lambda _owner, _repository, token: dependabot_tokens.append(token) or [],
    )
    monkeypatch.setattr(
        scanner_services,
        "run_trivy_sbom",
        lambda *_args, **_kwargs: (ProcessResult(0, b"", b""), sbom),
    )
    monkeypatch.setattr(
        scanner_services,
        "run_osv_scanner",
        lambda *_args, **_kwargs: (ProcessResult(0, b"", b""), ()),
    )
    monkeypatch.setattr(
        scanner_services,
        "run_trivy_findings",
        lambda *_args, **_kwargs: (ProcessResult(0, b"", b""), ()),
    )
    monkeypatch.setattr(
        scanner_services, "scanner_version", lambda *_args, **_kwargs: "1.0"
    )

    result = scanner_services.scan_registered_repository(scan_id)

    assert result.status == ScanRun.Status.SUCCEEDED
    assert checkout_tokens == ["worker-only-token-value"]
    assert dependabot_tokens == ["worker-only-token-value"]
    assert dispatched == [scan_id]
    assert "worker-only-token-value" not in str(result.metadata)
    assert "credential_secret_name" not in result.metadata


@pytest.mark.parametrize("reason", ["disabled", "unverified", "moved", "deactivated"])
def test_scan_revalidates_permissions_and_scope_before_reserving(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, _, asset, run = workflow_scan
    claim = claim_ready_steps(run_id=run.pk)[0]
    if reason == "disabled":
        monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", False)
    elif reason == "unverified":
        WebTarget.objects.filter(asset=asset).update(verified_until=timezone.now())
    elif reason == "moved":
        asset.project = Project.objects.create(name="Different project")
        asset.save(update_fields=["project"])
    else:
        admin.is_active = False
        admin.save(update_fields=["is_active"])
    with pytest.raises((PermissionDenied, ValidationError)):
        start_scan_step(run_id=run.pk, step_id="scan", token=claim.token)
    assert not WorkflowScanAttempt.objects.exists()
    assert not ScanRun.objects.exists()


def test_uncertain_publication_is_never_sent_twice(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, _, run = workflow_scan
    sent: list[int] = []

    def fail_send(scan_id: int) -> None:
        sent.append(scan_id)
        raise OperationalError("delivery unknown")

    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", fail_send)
    claim = claim_ready_steps(run_id=run.pk)[0]
    submission = start_scan_step(run_id=run.pk, step_id="scan", token=claim.token)
    scan_id = submission.scan_id
    assert submission.delivery == "uncertain"
    assert ScanRun.objects.get(pk=scan_id).metadata["dispatch_uncertain"] is True
    assert start_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == submission
    assert sent == [scan_id]
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == "waiting"
    assert claim_ready_steps(run_id=run.pk) == []

    def fake_probe(**kwargs: object) -> ProbeResult:
        with kwargs["authorize"]():
            pass
        return ProbeResult(checks={"http": ProbeCheck("available", {"status": 200})})

    monkeypatch.setattr(web_scans, "probe_target", fake_probe)
    assert web_scans.scan_registered_web_target(scan_id).status == ScanRun.Status.SUCCEEDED
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == "completed"
    assert sent == [scan_id]


def test_confirmed_failed_scan_can_retry_but_stale_claim_cannot(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, _, run = workflow_scan
    sent: list[int] = []
    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", sent.append)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(ValidationError):
        start_scan_step(run_id=run.pk, step_id="scan", token=uuid4())
    scan_id = start_scan_step(run_id=run.pk, step_id="scan", token=claim.token).scan_id
    ScanRun.objects.filter(pk=scan_id).update(status=ScanRun.Status.FAILED)
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == "retrying"
    with pytest.raises(ValidationError):
        start_scan_step(run_id=run.pk, step_id="scan", token=claim.token)
    second = claim_ready_steps(run_id=run.pk)[0]
    new_scan_id = start_scan_step(run_id=run.pk, step_id="scan", token=second.token).scan_id
    assert sent == [scan_id, new_scan_id]
    assert list(
        WorkflowScanAttempt.objects.order_by("number").values_list("scan_id", flat=True)
    ) == [
        scan_id,
        new_scan_id,
    ]
    ScanRun.objects.filter(pk=new_scan_id).update(status=ScanRun.Status.PARTIAL)
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=second.token) == "completed"
    assert run.steps.get(step_id="scan").status == WorkflowStepRun.Status.FAILED


def test_unconfirmed_initial_dispatch_stays_pending_without_republication(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, _, run = workflow_scan
    calls: list[int] = []

    def interrupted(scan_id: int, kind: str) -> bool:
        calls.append(scan_id)
        raise RuntimeError("Publication interrupted")

    monkeypatch.setattr("ciclosec.workflows.scan_actions._dispatch", interrupted)
    claim = claim_ready_steps(run_id=run.pk)[0]
    with pytest.raises(RuntimeError, match="Publication interrupted"):
        start_scan_step(run_id=run.pk, step_id="scan", token=claim.token)
    submission = start_scan_step(run_id=run.pk, step_id="scan", token=claim.token)
    assert submission.delivery == "pending"
    assert calls == [submission.scan_id]
    assert reconcile_scan_step(run_id=run.pk, step_id="scan", token=claim.token) == "waiting"


def test_concurrent_scan_reservation_publishes_only_once(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL row locking is required.")
    _, _, _, run = workflow_scan
    sent: list[int] = []
    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", sent.append)
    claim = claim_ready_steps(run_id=run.pk)[0]
    barrier = Barrier(2)

    def start() -> int:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return start_scan_step(run_id=run.pk, step_id="scan", token=claim.token).scan_id
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        scan_ids = list(pool.map(lambda _: start(), range(2)))
    assert len(set(scan_ids)) == 1
    assert sent == [scan_ids[0]]
    assert WorkflowScanAttempt.objects.count() == 1


@pytest.mark.parametrize("reason", ["disabled", "moved", "deactivated", "archived", "stopped"])
def test_worker_rechecks_workflow_authorization_before_start(
    workflow_scan: tuple[AbstractBaseUser, Project, Asset, WorkflowRun],
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, project, asset, run = workflow_scan
    monkeypatch.setattr("ciclosec.scanners.tasks.scan_web_target_task.delay", lambda _: None)
    claim = claim_ready_steps(run_id=run.pk)[0]
    scan_id = start_scan_step(run_id=run.pk, step_id="scan", token=claim.token).scan_id
    if reason == "disabled":
        monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", False)
    elif reason == "moved":
        asset.project = Project.objects.create(name="Moved project")
        asset.save(update_fields=["project"])
    elif reason == "deactivated":
        admin.is_active = False
        admin.save(update_fields=["is_active"])
    elif reason == "archived":
        project.archived = True
        project.save(update_fields=["archived"])
    else:
        mark_step_uncertain(actor_id=admin.pk, run_id=run.pk, step_id="scan")

    def unexpected_probe(**kwargs: object) -> ProbeResult:
        pytest.fail("A workflow scan was started after authorization was revoked")

    monkeypatch.setattr(web_scans, "probe_target", unexpected_probe)
    scan = web_scans.scan_registered_web_target(scan_id)
    assert scan.status == ScanRun.Status.CANCELLED
