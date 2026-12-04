"""Bounded, redacted scan report data shared by all presentation channels."""

import re
from datetime import datetime
from typing import Literal

from django.utils import timezone
from pydantic import BaseModel, ConfigDict

from ciclosec.assets.models import Asset
from ciclosec.findings.models import Finding
from ciclosec.scans.models import ScanRun

MAX_SCANS = 500
MAX_FINDINGS = 5000


class ReportError(ValueError):
    """A report request cannot be fulfilled safely."""


class ReportScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: int | None
    asset_id: int
    start: datetime | None
    end: datetime | None
    affected_status: str | None


class ReportScan(BaseModel):
    id: int
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    warning_count: int
    has_error: bool


class ReportFinding(BaseModel):
    id: int
    scan_id: int
    kind: str
    source: str
    severity: str
    affected_status: str
    confidence: str
    advisory_id: str | None


class ScanReport(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    scope: ReportScope
    scans: list[ReportScan]
    findings: list[ReportFinding]


def build_report(
    *,
    scan_id: int | None = None,
    asset_id: int | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    affected_status: str | None = None,
) -> ScanReport:
    """Return bounded normalized records without arbitrary scanner-supplied text."""
    if (scan_id is None) == (asset_id is None):
        raise ReportError("Specify exactly one scan_id or asset_id.")
    if any(
        value is not None and (isinstance(value, bool) or value <= 0 or value > 2**63 - 1)
        for value in (scan_id, asset_id)
    ):
        raise ReportError("Identifiers must be positive 64-bit integers.")
    if scan_id is not None and (start is not None or end is not None):
        raise ReportError("Date filters apply only to asset reports.")
    if any(value is not None and timezone.is_naive(value) for value in (start, end)):
        raise ReportError("Dates must include a timezone.")
    if start is not None and end is not None and start >= end:
        raise ReportError("Start must precede end.")
    if affected_status is not None and affected_status not in Finding.AffectedStatus.values:
        raise ReportError("Unsupported affected status.")

    scans = ScanRun.objects.only(
        "id", "status", "created_at", "started_at", "finished_at", "warnings", "error_summary"
    ).order_by("created_at", "id")
    if scan_id is not None:
        scan = ScanRun.objects.only("id", "asset_id").filter(pk=scan_id).first()
        if scan is None:
            raise ReportError("Scan does not exist.")
        asset_id = scan.asset_id
        scans = scans.filter(pk=scan_id)
    else:
        assert asset_id is not None
        if not Asset.objects.filter(pk=asset_id).exists():
            raise ReportError("Asset does not exist.")
        scans = scans.filter(asset_id=asset_id)
        if start is not None:
            scans = scans.filter(created_at__gte=start)
        if end is not None:
            scans = scans.filter(created_at__lt=end)
    assert asset_id is not None
    selected = list(scans[: MAX_SCANS + 1])
    if len(selected) > MAX_SCANS:
        raise ReportError("Too many scans; narrow the date range.")
    if any(not isinstance(scan.warnings, list) for scan in selected):
        raise ReportError("Scan warnings are invalid.")
    findings = Finding.objects.only(
        "id", "scan_run_id", "kind", "source", "severity", "affected_status", "confidence",
        "external_id",
    ).filter(scan_run_id__in=[scan.pk for scan in selected])
    if affected_status is not None:
        findings = findings.filter(affected_status=affected_status)
    selected_findings = list(findings.order_by("scan_run_id", "id")[: MAX_FINDINGS + 1])
    if len(selected_findings) > MAX_FINDINGS:
        raise ReportError("Too many findings; narrow the report scope.")

    def allowed(value: str, values: list[str]) -> str:
        return value if value in values else "unknown"

    return ScanReport(
        scope=ReportScope(
            scan_id=scan_id, asset_id=asset_id, start=start, end=end,
            affected_status=affected_status,
        ),
        scans=[
            ReportScan(
                id=scan.pk,
                status=allowed(scan.status, ScanRun.Status.values),
                created_at=scan.created_at,
                started_at=scan.started_at,
                finished_at=scan.finished_at,
                warning_count=len(scan.warnings),
                has_error=bool(scan.error_summary),
            )
            for scan in selected
        ],
        findings=[
            ReportFinding(
                id=finding.pk,
                scan_id=finding.scan_run_id,
                kind=allowed(finding.kind, Finding.Kind.values),
                source=allowed(finding.source, Finding.Source.values),
                severity=allowed(
                    finding.severity.lower(),
                    ["critical", "high", "medium", "low", "informational", "unknown"],
                ),
                affected_status=allowed(finding.affected_status, Finding.AffectedStatus.values),
                confidence=allowed(finding.confidence, Finding.Confidence.values),
                advisory_id=(
                    finding.external_id
                    if re.fullmatch(
                        r"(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}"
                        r"-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})",
                        finding.external_id,
                        flags=re.IGNORECASE,
                    )
                    else None
                ),
            )
            for finding in selected_findings
        ],
    )
