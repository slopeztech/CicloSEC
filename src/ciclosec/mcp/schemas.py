"""Structured output models for CicloSec MCP tools."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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
    include_licenses: bool
    include_project_metrics: bool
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


class ServiceDataFlowSummary(MCPOutput):
    flow: str
    classification: str
    source_refs: list[str]
    destination_refs: list[str]


class ServiceSummary(MCPOutput):
    id: int
    bom_ref: str
    group: str
    name: str
    version: str
    description: str
    provider_name: str
    provider_urls: list[str]
    provider_url_count: int
    authenticated: bool | None
    x_trust_boundary: bool | None
    endpoints: list[str]
    endpoint_count: int
    endpoints_redacted: bool
    data_flows: list[ServiceDataFlowSummary]


class ServicePage(MCPOutput):
    asset_id: int
    scan_run_id: int | None
    sbom_document_id: int | None
    sbom_format: str | None
    sbom_checksum_sha256: str | None
    total: int
    limit: int
    offset: int
    items: list[ServiceSummary]


class LicenseDeclarationSummary(MCPOutput):
    provenance: str
    source_location: str
    raw_value: Any
    expression: str
    normalized_expression: str
    status: str
    license_identifiers: list[str]
    unresolved_identifiers: list[str]
    catalog: dict[str, Any]
    groups: list[str]


class SBOMLicenseSummary(MCPOutput):
    occurrence_id: int
    component_id: int
    name: str
    ecosystem: str
    purl: str | None
    version: str
    relationship: str
    scope: str
    declarations: list[LicenseDeclarationSummary]


class SBOMLicensePage(MCPOutput):
    asset_id: int
    scan_run_id: int | None
    sbom_format: str | None
    sbom_checksum_sha256: str | None
    total: int
    limit: int
    offset: int
    items: list[SBOMLicenseSummary]


class ComponentImpactVulnerability(MCPOutput):
    finding_id: int
    vulnerability_id: int | None
    canonical_id: str | None
    external_id: str
    affected_status: str
    severity: str


class ComponentImpactSummary(MCPOutput):
    occurrence_id: int
    sbom_document_id: int
    scan_run_id: int
    asset_id: int
    asset_name: str
    project_id: int | None
    project_name: str | None
    project_version_id: int | None
    project_version: str | None
    purl: str | None
    ecosystem: str
    name: str
    version: str
    relationship: str
    scope: str
    vulnerabilities: list[ComponentImpactVulnerability]


class ComponentImpactPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[ComponentImpactSummary]


class SBOMGraphNode(MCPOutput):
    occurrence_id: int
    bom_ref: str
    component_id: int
    purl: str | None
    ecosystem: str
    name: str
    version: str
    relationship: str
    scope: str


class SBOMGraphEdge(MCPOutput):
    source_occurrence_id: int
    target_occurrence_id: int


class SBOMGraphPage(MCPOutput):
    sbom_document_id: int
    scan_run_id: int
    format: str
    max_depth: int
    max_nodes: int
    root_occurrence_ids: list[int]
    nodes: list[SBOMGraphNode]
    edges: list[SBOMGraphEdge]
    unknown_occurrence_count: int
    truncated: bool
    incomplete: bool
    cycle_detected: bool


class SBOMCompareCounts(MCPOutput):
    added: int
    removed: int
    updated: int
    relationship_changed: int
    ambiguous: int


class SBOMCompareChange(MCPOutput):
    kind: str
    identity: str
    identity_type: str
    reason: str | None = None
    before_count: int | None = None
    after_count: int | None = None
    before: Any
    after: Any
    relationship_changed: bool | None = None
    version_ambiguous: bool | None = None


class SBOMComparePage(MCPOutput):
    before_sbom_document_id: int
    after_sbom_document_id: int
    counts: SBOMCompareCounts
    ambiguous_relationships: int
    total: int
    limit: int
    offset: int
    items: list[SBOMCompareChange]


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
    decision_events: list[dict[str, Any]] = Field(default_factory=list)


class FindingPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[FindingSummary]


class PolicyEvaluationSummary(MCPOutput):
    id: int
    policy_id: int
    policy_name: str
    policy_version: int
    asset_id: int
    scan_run_id: int
    input_sha256: str
    outcome: Literal["pass", "warn", "fail", "unknown"]
    execution_status: Literal["complete", "partial"]
    summary: dict[str, Any]
    violations: list[dict[str, Any]]
    created_at: datetime


class PolicyEvaluationResult(MCPOutput):
    asset_id: int
    scan_run_id: int
    input_sha256: str
    outcome: Literal["pass", "warn", "fail", "unknown"]
    execution_status: Literal["complete", "partial"]
    policy_count: int
    items: list[PolicyEvaluationSummary]


class PolicyEvaluationPage(MCPOutput):
    total: int
    items: list[PolicyEvaluationSummary]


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


class ProjectMetricSnapshotSummary(MCPOutput):
    id: int
    project_id: int
    project_version_id: int | None
    captured_by_id: int
    captured_at: datetime
    calculation_version: str
    source_fingerprint: str
    rules: dict[str, Any]
    coverage: dict[str, Any]
    metrics: dict[str, Any]


class ProjectMetricSnapshotPage(MCPOutput):
    project_id: int
    project_version_id: int | None
    total: int
    limit: int
    offset: int
    items: list[ProjectMetricSnapshotSummary]


class ProjectMetricSnapshotComparison(MCPOutput):
    project_id: int
    project_version_id: int | None
    before: ProjectMetricSnapshotSummary
    after: ProjectMetricSnapshotSummary
    delta: dict[str, Any]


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


class PrivateAdvisoryRevisionSummary(MCPOutput):
    version: int
    action: str
    status: str
    title: str
    description: str
    severity: str
    ecosystem: str
    package_name: str
    package_purl: str
    affected_versions: list[str]
    affected_scope_complete: bool
    fixed_version: str
    related_vulnerability_id: int | None
    change_reason: str
    created_by_id: int
    created_at: datetime


class PrivateAdvisorySummary(MCPOutput):
    id: int
    project_id: int
    advisory_id: str
    created_at: datetime
    updated_at: datetime
    current_revision: PrivateAdvisoryRevisionSummary


class PrivateAdvisoryPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[PrivateAdvisorySummary]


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
    justification_type: str = "other"
    comment: str = ""
    expires_at: datetime | None = None
    is_expired: bool = False
    is_inherited: bool = False
    identity_id: int | None = None
    updated_at: datetime | None = None


class PolicyViolationSummary(MCPOutput):
    id: int
    evaluation_id: int
    asset_id: int
    policy_id: int
    policy_name: str
    policy_version: int
    scan_run_id: int
    rule_id: str
    outcome: str
    state: str
    evidence: Any
    review: dict[str, Any] | None = None
    review_events: list[dict[str, Any]] = Field(default_factory=list)


class PolicyViolationPage(MCPOutput):
    total: int
    limit: int
    offset: int
    items: list[PolicyViolationSummary]


class PolicyViolationReviewResult(MCPOutput):
    violation_id: int
    status: str
    justification_type: str
    reason: str
    comment: str
    assignee_id: int | None
    decided_by_id: int
    expires_at: datetime | None
