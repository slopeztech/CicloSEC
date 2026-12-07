"""Provider tasks enqueue finding reevaluation after successful imports."""

import pickle
import traceback

import pytest
from celery.exceptions import Retry

from ciclosec.intelligence import tasks
from ciclosec.intelligence.providers import ProviderSyncError, SyncOutcome


@pytest.mark.parametrize(
    ("task_name", "sync_name", "provider"),
    [
        ("sync_cisa_kev_task", "sync_cisa_kev", "cisa_kev"),
        ("sync_osv_task", "sync_osv", "osv"),
        (
            "sync_github_advisories_task",
            "sync_github_advisories",
            "github_advisories",
        ),
        ("sync_nvd_task", "sync_nvd", "nvd"),
        ("sync_epss_task", "sync_epss", "epss"),
    ],
)
def test_provider_task_schedules_finding_and_policy_reevaluation(
    monkeypatch: pytest.MonkeyPatch,
    task_name: str,
    sync_name: str,
    provider: str,
) -> None:
    outcome = SyncOutcome(
        provider=provider,
        status="succeeded",
        records_processed=1,
        coverage_complete=True,
    )
    scheduled: list[bool] = []
    policy_scheduled: list[bool] = []
    monkeypatch.setattr(tasks, sync_name, lambda: outcome)
    monkeypatch.setattr(
        tasks.reevaluate_findings_task,
        "delay",
        lambda: scheduled.append(True),
    )
    monkeypatch.setattr(
        tasks.reevaluate_security_policies_task,
        "delay",
        lambda: policy_scheduled.append(True),
    )

    result = getattr(tasks, task_name).run()

    assert result["provider"] == provider
    assert scheduled == [True]
    assert policy_scheduled == [True]


@pytest.mark.parametrize(
    ("task_name", "sync_name"),
    [
        ("sync_cisa_kev_task", "sync_cisa_kev"),
        ("sync_osv_task", "sync_osv"),
        ("sync_github_advisories_task", "sync_github_advisories"),
        ("sync_nvd_task", "sync_nvd"),
        ("sync_epss_task", "sync_epss"),
    ],
)
@pytest.mark.parametrize("retries", [0, 5])
def test_provider_task_failure_excludes_internal_exception(
    monkeypatch: pytest.MonkeyPatch, task_name: str, sync_name: str, retries: int
) -> None:
    task = getattr(tasks, task_name)
    retry_arguments = []

    def fail() -> None:
        raise ProviderSyncError("private-provider-sentinel")

    def retry(**kwargs: object) -> None:
        retry_arguments.append(kwargs)
        raise Retry(exc=kwargs["exc"])

    monkeypatch.setattr(tasks, sync_name, fail)
    monkeypatch.setattr(tasks, "_task_retry_delay", lambda _retries: 7)
    monkeypatch.setattr(task, "retry", retry)
    monkeypatch.setattr(
        tasks.reevaluate_findings_task, "delay", lambda: pytest.fail("No reevaluation on failure")
    )
    task.push_request(id=None, retries=retries)
    try:
        with pytest.raises(Retry if retries == 0 else ProviderSyncError) as caught:
            task.run()
    finally:
        task.pop_request()

    assert "private-provider-sentinel" not in "".join(traceback.format_exception(caught.value))
    assert b"private-provider-sentinel" not in pickle.dumps(caught.value)
    if retries == 0:
        assert len(retry_arguments) == 1
        assert retry_arguments[0]["countdown"] == 7
        assert isinstance(retry_arguments[0]["exc"], ProviderSyncError)
        assert str(retry_arguments[0]["exc"]) == "Provider synchronization failed."
    else:
        assert not retry_arguments
        assert str(caught.value) == "Provider synchronization failed."


def test_provider_task_does_not_hide_unexpected_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> None:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(tasks, "sync_cisa_kev", fail)
    with pytest.raises(RuntimeError, match="unexpected failure"):
        tasks.sync_cisa_kev_task.run()


@pytest.mark.parametrize(
    ("status", "continue_bootstrap", "expected_scheduled"),
    [
        ("succeeded", False, True),
        ("partial", False, True),
        ("partial", True, False),
        ("failed", False, False),
    ],
)
def test_reevaluation_is_scheduled_only_after_a_finished_sync(
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    continue_bootstrap: bool,
    expected_scheduled: bool,
) -> None:
    scheduled: list[bool] = []
    policy_scheduled: list[bool] = []
    monkeypatch.setattr(
        tasks.reevaluate_findings_task,
        "delay",
        lambda: scheduled.append(True),
    )
    monkeypatch.setattr(
        tasks.reevaluate_security_policies_task,
        "delay",
        lambda: policy_scheduled.append(True),
    )

    tasks._schedule_finding_reevaluation(
        SyncOutcome(
            provider="osv",
            status=status,
            records_processed=1,
            continue_bootstrap=continue_bootstrap,
        )
    )

    assert scheduled == ([True] if expected_scheduled else [])
    assert policy_scheduled == ([True] if expected_scheduled else [])


def test_osv_partial_batch_restarts_bounded_chain_after_cooldown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tasks,
        "sync_osv",
        lambda: SyncOutcome("osv", "partial", 200, continue_bootstrap=True),
    )
    scheduled: list[bool] = []
    monkeypatch.setattr(
        tasks.sync_osv_task, "apply_async", lambda **kwargs: scheduled.append(kwargs)
    )
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: pytest.fail("too early"))

    result = tasks.sync_osv_task.run(batches_remaining=1)

    assert result["continue_bootstrap"]
    assert scheduled == [
        {
            "kwargs": {"batches_remaining": tasks.OSV_BATCHES_PER_CHAIN},
            "countdown": tasks.OSV_CHAIN_COOLDOWN_SECONDS,
        }
    ]


def test_osv_continuation_is_explicitly_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tasks,
        "sync_osv",
        lambda: SyncOutcome("osv", "partial", 200, continue_bootstrap=True),
    )
    scheduled: list[dict[str, object]] = []
    monkeypatch.setattr(
        tasks.sync_osv_task, "apply_async", lambda **kwargs: scheduled.append(kwargs)
    )
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: pytest.fail("too early"))

    tasks.sync_osv_task.run(batches_remaining=2)

    assert scheduled == [{"kwargs": {"batches_remaining": 1}, "countdown": 2}]
    with pytest.raises(ValueError, match="between 1 and 10"):
        tasks.sync_osv_task.run(batches_remaining=tasks.OSV_BATCHES_PER_CHAIN + 1)


@pytest.mark.parametrize("provider", ["debian", "ubuntu", "redhat", "alpine"])
def test_distribution_task_continues_its_own_provider(
    monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    task = getattr(tasks, f"sync_{provider}_osv_task")
    seen = []
    scheduled = []
    monkeypatch.setattr(
        tasks,
        "sync_distribution_osv",
        lambda value: (
            seen.append(value) or SyncOutcome(value, "partial", 1, continue_bootstrap=True)
        ),
    )
    monkeypatch.setattr(task, "apply_async", lambda **kwargs: scheduled.append(kwargs))
    result = task.run(batches_remaining=2)
    assert result["provider"] == provider + "_osv"
    assert seen == [provider + "_osv"]
    assert scheduled == [{"kwargs": {"batches_remaining": 1}, "countdown": 2}]


@pytest.mark.parametrize("provider", ["debian", "ubuntu", "redhat", "alpine"])
def test_distribution_completion_schedules_policy_reevaluation(
    monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    task = getattr(tasks, f"sync_{provider}_osv_task")
    scheduled: list[bool] = []
    monkeypatch.setattr(
        tasks,
        "sync_distribution_osv",
        lambda value: SyncOutcome(value, "succeeded", 1, coverage_complete=True),
    )
    monkeypatch.setattr(tasks.reevaluate_findings_task, "delay", lambda: None)
    monkeypatch.setattr(
        tasks.reevaluate_security_policies_task,
        "delay",
        lambda: scheduled.append(True),
    )

    task.run()

    assert scheduled == [True]


@pytest.mark.parametrize("provider", ["debian_osv", "ubuntu_osv", "redhat_osv", "alpine_osv"])
def test_distribution_scheduling_is_opt_in(provider: str) -> None:
    from ciclosec.common.config import CicloSecConfig, IntelligenceProviderConfig
    from ciclosec.project.celery import build_beat_schedule

    config = CicloSecConfig()
    assert f"sync-{provider}" not in build_beat_schedule(config)
    config.intelligence.providers[provider] = IntelligenceProviderConfig(enabled=True)
    assert build_beat_schedule(config)[f"sync-{provider}"]["task"].endswith(f"sync_{provider}_task")
