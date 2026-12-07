"""Bounded, redacted scan report data shared by all presentation channels."""

import re
from datetime import datetime
from typing import Literal

from django.core.exceptions import ValidationError
from django.utils import timezone
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

from ciclosec.assets import metrics as asset_metrics
from ciclosec.assets.access import visible_assets, visible_scans
from ciclosec.assets.models import Asset
from ciclosec.findings.models import Finding
from ciclosec.intelligence.models import AdvisoryRecord, IntelligenceSource
from ciclosec.inventory.models import ComponentLicenseDeclaration
from ciclosec.scanners.web_probes import SECURITY_HEADERS
from ciclosec.scans.models import PortObservation, ReportHistoryEntry, ScanRun
from ciclosec.scans.services import scan_diagnostic_messages, scan_source_executions

MAX_SCANS = 500
MAX_FINDINGS = 5000
MAX_PORTS = 5000
MAX_LICENSE_DECLARATIONS = 5000


class ReportError(ValueError):
    """A report request cannot be fulfilled safely."""


class ReportScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: int | None
    asset_id: int
    start: datetime | None
    end: datetime | None
    affected_status: str | None


class ScannerCoverage(BaseModel):
    source: str
    status: str
    finding_count: int | None
    duration_ms: int | None
    version: str | None
    diagnostic: str | None
    scope: str | None


class ReportScan(BaseModel):
    id: int
    status: str
    analysis_type: str = "unknown"
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    warning_count: int
    has_error: bool
    diagnostic_messages: list[str] = Field(default_factory=list)
    sources: list[ScannerCoverage] = Field(default_factory=list)


class ReportFinding(BaseModel):
    id: int
    scan_id: int
    kind: str
    source: str
    severity: str
    affected_status: str
    confidence: str
    advisory_id: str | None
    correlation_evidence: list["ReportEvidence"] = Field(default_factory=list)


class ReportEvidence(BaseModel):
    provider: str
    source_status: str
    package_matches: bool | None
    version_result: bool | None
    scope_incomplete: bool


class ReportPort(BaseModel):
    scan_id: int
    port: int
    state: str
    service: str
    product: str
    version: str
    detection: str


class ReportWebCheck(BaseModel):
    scan_id: int
    name: str
    status: str
    value: dict[str, bool | int | str] | str | None


class ReportLicenseDeclaration(BaseModel):
    scan_id: int
    component: str
    version: str
    normalized_expression: str
    status: str
    provenance: str
    source_location: str
    catalog_spdx_version: str
    catalog_attribution: str


class ProjectMetricCoverage(BaseModel):
    basis: str
    enabled_assets: int
    included_assets: int
    succeeded_assets: int
    partial_assets: int
    unavailable_assets: int
    latest_scan_status_counts: dict[str, int]
    complete: bool


class ProjectComponentMetrics(BaseModel):
    occurrences: int
    unique_components: int


class ProjectVulnerabilityMetrics(BaseModel):
    total: int
    affected_status: dict[str, int]


class ProjectRiskMetrics(BaseModel):
    assessments: int
    levels: dict[str, int]
    mean_score: float | None


class ProjectPolicyViolationMetrics(BaseModel):
    total: int
    states: dict[str, int]


class ProjectMetricValues(BaseModel):
    components: ProjectComponentMetrics
    vulnerabilities: ProjectVulnerabilityMetrics
    risk: ProjectRiskMetrics
    policy_violations: ProjectPolicyViolationMetrics


class ProjectMetricTrendPoint(BaseModel):
    captured_at: datetime
    project_version_id: int | None
    calculation_version: str
    coverage: ProjectMetricCoverage
    metrics: ProjectMetricValues


class ProjectMetricTrend(BaseModel):
    project_version_id: int | None
    latest: ProjectMetricTrendPoint
    previous: ProjectMetricTrendPoint | None
    delta: ProjectMetricValues | None


class ScanReport(BaseModel):
    schema_version: Literal["1.5"] = "1.5"
    scope: ReportScope
    scans: list[ReportScan]
    findings: list[ReportFinding]
    ports: list[ReportPort] = Field(default_factory=list)
    web_checks: list[ReportWebCheck] = Field(default_factory=list)
    license_declarations: list[ReportLicenseDeclaration] = Field(default_factory=list)
    license_assessment_notice: str | None = None
    project_metric_trend: ProjectMetricTrend | None = None
    _package_details: dict[int, tuple[str, str]] = PrivateAttr(default_factory=dict)
    _include_packages: bool = PrivateAttr(default=False)
    _include_evidence: bool = PrivateAttr(default=False)
    _include_licenses: bool = PrivateAttr(default=False)
    _include_project_metrics: bool = PrivateAttr(default=False)


def web_checks_for_scan(scan: ScanRun) -> list[ReportWebCheck]:
    if scan.scanner_name != "web-posture":
        return []
    if not isinstance(scan.metadata, dict):
        raise ReportError("Invalid web check metadata.")
    checks = scan.metadata.get("web_checks", {})
    if not isinstance(checks, dict):
        raise ReportError("Invalid web check metadata.")
    names = {
        "dns_a",
        "dns_aaaa",
        "dns_caa",
        "dns_spf",
        "dns_dmarc",
        "tls",
        "http",
        "security_headers",
        "cookies",
        "redirect",
        "security_txt",
    }
    if set(checks) - names:
        raise ReportError("Unsupported web check in report.")
    result = []
    for name, check in checks.items():
        if not isinstance(check, dict) or set(check) != {"status", "value"}:
            raise ReportError("Invalid web check metadata.")
        status, value = check["status"], check["value"]
        if status not in ("available", "unavailable", "skipped"):
            raise ReportError("Invalid web check status.")
        valid = value is None if status != "available" else False
        if status == "available":
            if name == "redirect":
                valid = value in (
                    "https_upgrade",
                    "different_origin",
                    "in_scope",
                    "out_of_scope",
                    "unknown",
                )
            elif isinstance(value, dict):
                if name in ("dns_a", "dns_aaaa", "dns_caa", "dns_spf", "dns_dmarc"):
                    valid = (
                        set(value) == {"count"}
                        and type(value["count"]) is int
                        and 0 <= value["count"] <= 65535
                    )
                elif name in ("http", "security_txt"):
                    valid = (
                        set(value) == {"status"}
                        and type(value["status"]) is int
                        and 100 <= value["status"] <= 599
                    )
                elif name == "security_headers":
                    valid = set(value) == set(SECURITY_HEADERS) and all(
                        type(item) is bool for item in value.values()
                    )
                elif name == "cookies":
                    valid = set(value) == {"total", "secure", "http_only", "same_site"} and all(
                        type(item) is int and 0 <= item <= 100 for item in value.values()
                    )
                elif name == "tls":
                    valid = (
                        set(value)
                        == {
                            "verified",
                            "expires_at",
                            "remaining_seconds",
                            "negotiated_version",
                        }
                        and value["verified"] is True
                        and isinstance(value["expires_at"], str)
                        and re.fullmatch(
                            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", value["expires_at"]
                        )
                        is not None
                        and type(value["remaining_seconds"]) is int
                        and 0 <= value["remaining_seconds"] <= 31557600000
                        and value["negotiated_version"]
                        in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
                    )
        if not valid:
            raise ReportError("Invalid web check value.")
        result.append(ReportWebCheck(scan_id=scan.pk, name=name, status=status, value=value))
    return result


def record_report_history(report: ScanReport, *, actor_id: int, format: str, channel: str) -> None:
    ReportHistoryEntry.objects.create(
        actor_id=actor_id,
        asset_id_value=report.scope.asset_id,
        scan_id_value=report.scope.scan_id,
        start=report.scope.start,
        end=report.scope.end,
        affected_status=report.scope.affected_status or "",
        format=format,
        include_packages=report._include_packages,
        include_evidence=report._include_evidence,
        include_licenses=report._include_licenses,
        include_project_metrics=report._include_project_metrics,
        channel=channel,
        created_at=timezone.now(),
    )


def build_report(
    *,
    actor_id: int | None = None,
    scan_id: int | None = None,
    asset_id: int | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    affected_status: str | None = None,
    include_packages: bool = False,
    include_evidence: bool = False,
    include_licenses: bool = False,
    include_project_metrics: bool = False,
) -> ScanReport:
    """Return bounded records, including scanner-supplied port service details."""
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

    scans = visible_scans(
        actor_id,
        queryset=ScanRun.objects.only(
            "id",
            "status",
            "created_at",
            "started_at",
            "finished_at",
            "warnings",
            "error_summary",
            "scanner_name",
            "metadata",
            "project_version_id",
        ),
    ).order_by("created_at", "id")
    if scan_id is not None:
        scan = (
            visible_scans(actor_id, queryset=ScanRun.objects.only("id", "asset_id"))
            .filter(pk=scan_id)
            .first()
        )
        if scan is None:
            raise ReportError("Scan does not exist.")
        asset_id = scan.asset_id
        scans = scans.filter(pk=scan_id)
    else:
        assert asset_id is not None
        if not visible_assets(actor_id).filter(pk=asset_id).exists():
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
    project_metric_trend = None
    if include_project_metrics:
        project_id = Asset.objects.filter(pk=asset_id).values_list("project_id", flat=True).first()
        if project_id is not None:
            if actor_id is None:
                raise ReportError("Authenticated project access is required for project metrics.")
            version_id = (
                selected[0].project_version_id if scan_id is not None and selected else None
            )
            try:
                trend = asset_metrics.get_project_metric_trend(
                    actor_id=actor_id,
                    project_id=project_id,
                    project_version_id=version_id,
                )
            except (PermissionError, ValidationError):
                raise ReportError("Project metric trend is not available for this scope.") from None
            if trend is not None:
                project_metric_trend = ProjectMetricTrend.model_validate(
                    {key: value for key, value in trend.items() if key != "project_id"}
                )
    fields = [
        "id",
        "scan_run_id",
        "kind",
        "source",
        "severity",
        "affected_status",
        "confidence",
        "external_id",
    ]
    if include_packages:
        fields.extend(["package_name", "package_version"])
    if include_evidence:
        fields.append("evidence")
    findings = Finding.objects.only(*fields).filter(scan_run_id__in=[scan.pk for scan in selected])
    if affected_status is not None:
        findings = findings.filter(affected_status=affected_status)
    selected_findings = list(findings.order_by("scan_run_id", "id")[: MAX_FINDINGS + 1])
    if len(selected_findings) > MAX_FINDINGS:
        raise ReportError("Too many findings; narrow the report scope.")
    ports = list(
        PortObservation.objects.filter(scan_run_id__in=[scan.pk for scan in selected]).order_by(
            "scan_run_id", "port"
        )[: MAX_PORTS + 1]
    )
    if len(ports) > MAX_PORTS:
        raise ReportError("Too many port observations; narrow the report scope.")
    license_declarations: list[ComponentLicenseDeclaration] = []
    if include_licenses:
        license_declarations = list(
            ComponentLicenseDeclaration.objects.filter(
                occurrence__sbom_document__scan_run_id__in=[scan.pk for scan in selected]
            )
            .select_related(
                "occurrence__component",
                "occurrence__sbom_document",
                "catalog_snapshot",
            )
            .order_by("occurrence__sbom_document__scan_run_id", "occurrence_id", "position")[
                : MAX_LICENSE_DECLARATIONS + 1
            ]
        )
        if len(license_declarations) > MAX_LICENSE_DECLARATIONS:
            raise ReportError("Too many license declarations; narrow the report scope.")

    def safe_text(value: str) -> str:
        return "".join(
            c
            if c in "\t\n\r"
            or 32 <= ord(c) <= 0xD7FF
            or 0xE000 <= ord(c) <= 0xFFFD
            or 0x10000 <= ord(c) <= 0x10FFFF
            else " "
            for c in value
        )

    def allowed(value: str, values: list[str]) -> str:
        return value if value in values else "unknown"

    def evidence_for(finding: Finding) -> list[ReportEvidence]:
        if not include_evidence or finding.kind != Finding.Kind.VULNERABILITY:
            return []
        if not isinstance(finding.evidence, dict):
            raise ReportError("Invalid correlation evidence.")
        correlation = finding.evidence.get("correlation", {})
        if not isinstance(correlation, dict):
            raise ReportError("Invalid correlation evidence.")
        entries = correlation.get("evidence", [])
        if not isinstance(entries, list) or len(entries) > 50:
            raise ReportError("Invalid correlation evidence.")
        result = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ReportError("Invalid correlation evidence.")
            package_match = entry.get("package_matches")
            version_result = entry.get("version_result")
            incomplete = entry.get("scope_incomplete", False)
            if (
                (package_match is not None and type(package_match) is not bool)
                or (version_result is not None and type(version_result) is not bool)
                or type(incomplete) is not bool
            ):
                raise ReportError("Invalid correlation evidence.")
            provider = entry.get("provider")
            source_status = entry.get("source_status")
            result.append(
                ReportEvidence(
                    provider=provider if provider in AdvisoryRecord.Provider.values else "unknown",
                    source_status=(
                        source_status
                        if source_status in IntelligenceSource.Status.values
                        else "unknown"
                    ),
                    package_matches=package_match,
                    version_result=version_result,
                    scope_incomplete=incomplete,
                )
            )
        return result

    try:
        coverage = {scan.pk: scan_source_executions(scan) for scan in selected}
    except ValueError:
        raise ReportError("Invalid scanner coverage metadata.") from None
    report = ScanReport(
        scope=ReportScope(
            scan_id=scan_id,
            asset_id=asset_id,
            start=start,
            end=end,
            affected_status=affected_status,
        ),
        scans=[
            ReportScan(
                id=scan.pk,
                status=allowed(scan.status, ScanRun.Status.values),
                analysis_type={
                    "repository-security": "repository",
                    "container-image-security": "container_image",
                    "web-posture": "web",
                    "tcp-inventory": "tcp",
                }.get(scan.scanner_name, "unknown"),
                created_at=scan.created_at,
                started_at=scan.started_at,
                finished_at=scan.finished_at,
                warning_count=len(scan.warnings),
                has_error=bool(scan.error_summary),
                diagnostic_messages=scan_diagnostic_messages(scan),
                sources=[ScannerCoverage.model_validate(item) for item in coverage[scan.pk]],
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
                correlation_evidence=evidence_for(finding),
            )
            for finding in selected_findings
        ],
        ports=[
            ReportPort(
                scan_id=port.scan_run_id,
                port=port.port,
                state=safe_text(port.state),
                service=safe_text(port.service),
                product=safe_text(port.product),
                version=safe_text(port.version),
                detection=safe_text(port.detection),
            )
            for port in ports
        ],
        web_checks=[check for scan in selected for check in web_checks_for_scan(scan)],
        license_declarations=[
            ReportLicenseDeclaration(
                scan_id=declaration.occurrence.sbom_document.scan_run_id,
                component=safe_text(declaration.occurrence.component.name),
                version=safe_text(declaration.occurrence.version),
                normalized_expression=safe_text(declaration.normalized_expression),
                status=declaration.status,
                provenance=declaration.provenance,
                source_location=safe_text(declaration.source_location),
                catalog_spdx_version=declaration.catalog_snapshot.spdx_version,
                catalog_attribution=declaration.catalog_snapshot.attribution,
            )
            for declaration in license_declarations
        ],
        license_assessment_notice=(
            "La clasificación refleja sintaxis e identificadores; no es una conclusión jurídica."
            if include_licenses
            else None
        ),
        project_metric_trend=project_metric_trend,
    )
    if include_packages:
        report._include_packages = True
        report._package_details = {
            finding.pk: (safe_text(finding.package_name), safe_text(finding.package_version))
            for finding in selected_findings
            if finding.kind == Finding.Kind.VULNERABILITY
        }
    report._include_evidence = include_evidence
    report._include_licenses = include_licenses
    report._include_project_metrics = include_project_metrics
    return report
