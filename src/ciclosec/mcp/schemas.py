"""Structured output models for CicloSec MCP tools."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ciclosec.scans.reports import ReportWebCheck, ScannerCoverage


class MCPOutput(BaseModel):
    """Reject undeclared fields from query-service results."""

    model_config = ConfigDict(extra="forbid")


class AssetSummary(MCPOutput):
    id: int
    name: str
    kind: str
    environment: str
    exposure: str
    enabled: bool
    created_at: datetime


class AssetPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[AssetSummary]


class AssetSource(MCPOutput):
    resource: Literal["repository", "container_image", "web_target", "ip_target"]
    data: dict[str, Any]


class WebVerificationSummary(MCPOutput):
    host: str
    scheme: str
    port: int | None
    path_scope: str
    source_revision: int
    verified: bool
    verified_at: datetime | None
    verified_until: datetime | None
    verified_method: str


class IPTargetSummary(MCPOutput):
    address: str
    port_count: int
    ports: list[int]
    max_ports: int
    source_revision: int
    authorized: bool
    authorized_until: datetime | None
    timeout_seconds: int
    interval_seconds: int
    port_delay_seconds: int


class WebOwnershipResult(MCPOutput):
    result: str
    method: str | None = None
    challenge: str | None = None
    challenge_expires_at: datetime | None = None


class WebVerificationEventSummary(MCPOutput):
    id: int
    actor_id: int | None
    host: str
    source_revision: int
    method: str
    outcome: str
    created_at: datetime
    verified_until: datetime | None


class WebVerificationHistory(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[WebVerificationEventSummary]


class IPAuthorizationEventSummary(MCPOutput):
    id: int
    actor_id: int | None
    address: str
    source_revision: int
    outcome: str
    reference: str
    scope_sha256: str
    created_at: datetime
    authorized_until: datetime | None


class IPAuthorizationHistory(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[IPAuthorizationEventSummary]


class IPScope(MCPOutput):
    address: str
    ports: list[int]
    max_ports: int
    timeout_seconds: int
    interval_seconds: int
    port_delay_seconds: int


class IPAuthorizationEventDetail(IPAuthorizationEventSummary):
    scope: IPScope | None


class OpenAPIMetadata(MCPOutput):
    present: bool
    sha256: str | None
    uploaded_at: datetime | None
    current_scope: bool | None
    source_revision: int


class PortSummary(MCPOutput):
    port: int
    state: str
    service: str
    product: str
    version: str
    detection: str


class PortPage(MCPOutput):
    scan_id: int
    total: int
    limit: int
    offset: int
    items: list[PortSummary]


class WebCheckResults(MCPOutput):
    scan_id: int
    checks: list[ReportWebCheck]


class ConfigurationResult(MCPOutput):
    revision: int
    options: dict[str, Any]


class ConfigurationUpdateResult(MCPOutput):
    revision: int


class AccountSummary(MCPOutput):
    id: int
    username: str
    first_name: str
    last_name: str
    email: str
    is_staff: bool
    is_superuser: bool
    is_active: bool
    has_usable_password: bool
    last_login: datetime | None
    date_joined: datetime
    groups: list[int]
    user_permissions: list[int]


class GroupSummary(MCPOutput):
    id: int
    name: str
    permissions: list[int]


class PermissionSummary(MCPOutput):
    id: int
    name: str
    codename: str
    content_type__app_label: str
    content_type__model: str


class AccountAdminPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[AccountSummary]


class GroupAdminPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[GroupSummary]


class PermissionAdminPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[PermissionSummary]


class AuditSummary(MCPOutput):
    id: int
    actor_id: int
    created_at: datetime
    details: dict[str, Any]


class AuditPage(MCPOutput):
    kind: str
    total: int
    limit: int
    offset: int
    items: list[AuditSummary]


class CoverageCounts(MCPOutput):
    current: int
    partial: int
    failed: int
    in_progress: int
    stale: int
    never_scanned: int
    source_changed: int
    source_unknown: int


class AssetCoverage(MCPOutput):
    scope: str
    total_registered: int
    enabled_total: int
    disabled_total: int
    counts: CoverageCounts
    freshness_windows_seconds: dict[str, int]


class ScanRunSummary(MCPOutput):
    id: int
    asset_id: int
    asset_name: str
    scanner_name: str
    scanner_version: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    duration_seconds: float | None
    warning_count: int
    has_error: bool
    diagnostic_messages: list[str]
    dispatch_uncertain: bool
    cancellation_pending: bool


class ScanCoverage(MCPOutput):
    scan_id: int
    sources: list[ScannerCoverage]


class ScanRunPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[ScanRunSummary]


class ScanRequestResult(MCPOutput):
    asset_id: int
    scan_id: int | None
    status: str | None
    outcome: Literal[
        "accepted", "dispatch_pending", "delivery_uncertain", "duplicate", "queue_full"
    ]


class ScanCancellationResult(MCPOutput):
    id: int
    status: str
    cancellation_pending: bool


class ScheduleSummary(MCPOutput):
    source: dict[str, Any] | None
    source_fingerprint: str | None
    status: str
    reason: str | None = None
    last_scan_id: int | None


class ScheduleChangeResult(MCPOutput):
    status: str
    scan_id: int | None = None


class ReportHistorySummary(MCPOutput):
    id: int
    actor_id: int
    asset_id_value: int
    scan_id_value: int | None
    start: datetime | None
    end: datetime | None
    affected_status: str
    format: str
    include_packages: bool
    include_evidence: bool
    channel: str
    created_at: datetime


class ReportHistoryPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[ReportHistorySummary]


class ComponentSummary(MCPOutput):
    component_id: int
    name: str
    ecosystem: str
    component_type: str
    version: str
    relationship: str
    scope: str


class ComponentPage(MCPOutput):
    asset_id: int
    scan_run_id: int | None
    sbom_format: str | None
    sbom_checksum_sha256: str | None
    sbom_generated_at: datetime | None
    source_status: Literal["matched", "changed", "unknown"] | None
    total: int
    limit: int
    offset: int
    items: list[ComponentSummary]


class CorrelationEvidence(MCPOutput):
    provider: str
    advisory_id: str
    source_status: str
    package: str
    ecosystem: str
    package_matches: bool | None
    version_result: bool | None
    scope_incomplete: bool = False


class RiskAssessmentSummary(MCPOutput):
    score: int | None
    level: str
    policy_version: str
    factors: dict[str, Any]
    explanation: str
    assessed_at: datetime


class FindingSummary(MCPOutput):
    id: int
    asset_id: int
    asset_name: str
    scan_run_id: int
    asset_source_status: Literal["matched", "changed", "unknown"]
    vulnerability_id: int | None
    canonical_id: str | None
    source: str
    kind: str
    external_id: str
    aliases: list[str]
    package_name: str
    package_version: str
    severity: str
    title: str
    source_path: str
    line_number: int | None
    affected_status: str
    confidence: str
    evaluated_at: datetime | None
    correlation_evidence: list[CorrelationEvidence]
    risk_assessment: RiskAssessmentSummary | None
    decision: dict[str, Any] | None = None
    decision_events: list[dict[str, Any]] = []


class FindingPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[FindingSummary]


class SourceFreshnessSummary(MCPOutput):
    provider: str
    status: str
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    source_updated_at: datetime | None
    coverage_basis: str
    coverage_start_at: datetime | None
    coverage_end_at: datetime | None
    coverage_complete: bool | None


class SourceFreshnessResult(MCPOutput):
    sources: list[SourceFreshnessSummary]


class DashboardSummary(MCPOutput):
    coverage: AssetCoverage
    assets: AssetPage
    scans: ScanRunPage
    findings: FindingPage
    sources: list[SourceFreshnessSummary]


class ScanQueueStatus(MCPOutput):
    queued_count: int
    queued_limit: int
    running_count: int
    running_limit: int
    delivery_uncertain_count: int
    queue_full: bool


class ProviderRunSummary(MCPOutput):
    id: int
    status: str
    mode: str
    started_at: datetime
    completed_at: datetime | None
    records_fetched: int
    records_processed: int
    records_failed: int
    has_error: bool


class ProviderDetails(MCPOutput):
    provider: str
    status: str
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    source_updated_at: datetime | None
    coverage_basis: str
    coverage_start_at: datetime | None
    coverage_end_at: datetime | None
    coverage_complete: bool | None
    review_required: bool
    record_count: int
    active_record_count: int
    total: int
    limit: int
    offset: int
    items: list[ProviderRunSummary]


class ManualSyncProvider(MCPOutput):
    provider: str
    id: int | None
    task_id: str | None
    status: str
    duplicate: bool
    error: str | None


class ManualSyncResult(MCPOutput):
    providers: list[ManualSyncProvider]


class FindingDecisionResult(MCPOutput):
    finding_id: int
    status: str
    assignee_id: int | None
    decided_by_id: int
    reason: str
