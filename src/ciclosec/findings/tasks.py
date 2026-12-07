"""Celery tasks for persisted finding correlation and risk assessment."""

from celery import shared_task

from ciclosec.findings import policies
from ciclosec.findings.models import SecurityPolicy
from ciclosec.findings.services import (
    CorrelationError,
    discover_sbom_findings,
    reevaluate_findings,
)
from ciclosec.scans.models import ScanRun


@shared_task(  # type: ignore[untyped-decorator]
    name="ciclosec.findings.tasks.evaluate_security_policy_scan_task",
    acks_late=True,
)
def evaluate_security_policy_scan_task(scan_run_id: int) -> dict[str, object]:
    """Evaluate the current policies for one completed scan."""
    scan = ScanRun.objects.select_related("asset").get(pk=scan_run_id)
    if scan.status not in {
        ScanRun.Status.SUCCEEDED,
        ScanRun.Status.PARTIAL,
        ScanRun.Status.FAILED,
    }:
        return {"scan_run_id": scan.pk, "status": "not_terminal"}
    if not SecurityPolicy.objects.filter(enabled=True).exists():
        return {"scan_run_id": scan.pk, "status": "no_active_policy"}
    result = policies.evaluate_scan_policies(
        asset_id=scan.asset_id,
        scan_run_id=scan.pk,
        permission="read",
    )
    return {
        "scan_run_id": scan.pk,
        "outcome": result["outcome"],
        "policy_count": result["policy_count"],
        "execution_status": result["execution_status"],
    }


@shared_task(  # type: ignore[untyped-decorator]
    name="ciclosec.findings.tasks.reevaluate_findings_task",
    acks_late=True,
)
def reevaluate_findings_task() -> int:
    """Discover SBOM advisories and reevaluate findings without invoking scanners."""
    try:
        reevaluated = reevaluate_findings()
        if discover_sbom_findings():
            return reevaluate_findings()
        return reevaluated
    except CorrelationError:
        failure = CorrelationError("Finding correlation failed.")
    raise failure


@shared_task(  # type: ignore[untyped-decorator]
    name="ciclosec.findings.tasks.reevaluate_security_policies_task",
    acks_late=True,
)
def reevaluate_security_policies_task(
    after_scan_run_id: int = 0, limit: int = 50,
) -> dict[str, object]:
    """Reevaluate policy inputs in bounded idempotent batches."""
    if not SecurityPolicy.objects.filter(enabled=True).exists():
        return {
            "processed": 0,
            "after_scan_run_id": after_scan_run_id,
            "has_more": False,
            "outcomes": {},
        }
    result = policies.reevaluate_scan_batch(
        after_scan_run_id=after_scan_run_id,
        limit=limit,
    )
    if result["has_more"]:
        reevaluate_security_policies_task.apply_async(
            kwargs={
                "after_scan_run_id": result["after_scan_run_id"],
                "limit": limit,
            },
            countdown=2,
        )
    return result
