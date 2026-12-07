"""Durable scan execution history."""

from django.conf import settings
from django.db import models
from django.db.models import F, Q


class ScanConcurrencyGate(models.Model):
    """Singleton row used to serialize global scan capacity checks."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=Q(id=1), name="scan_concurrency_gate_singleton")
        ]


class ScanRun(models.Model):
    """One attempt to analyze an asset with a named tool."""

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        PARTIAL = "partial", "Partial"
        FAILED = "failed", "Failed"
        CANCELLED = "cancelled", "Cancelled"

    class Diagnostic(models.TextChoices):
        ASSET_DISABLED = "asset_disabled"
        ASSET_KIND_MISMATCH = "asset_kind_mismatch"
        REPOSITORY_MISSING = "repository_missing"
        REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED = "repository_scanner_network_not_authorized"
        CREDENTIAL_MISSING = "credential_missing"
        CREDENTIAL_NOT_AUTHORIZED = "credential_not_authorized"
        TEMPORARY_DIRECTORY_UNAVAILABLE = "temporary_directory_unavailable"
        REPOSITORY_CHECKOUT_FAILED = "repository_checkout_failed"
        REPOSITORY_SBOM_FAILED = "repository_sbom_failed"
        SBOM_INVALID = "sbom_invalid"
        SBOM_EMPTY_WITH_DEPENDENCY_FINDINGS = "sbom_empty_with_dependency_findings"
        OSV_UNAVAILABLE = "osv_unavailable"
        TRIVY_UNAVAILABLE = "trivy_unavailable"
        RUFF_UNAVAILABLE = "ruff_unavailable"
        RUFF_VERSION_UNAVAILABLE = "ruff_version_unavailable"
        SEMGREP_UNAVAILABLE = "semgrep_unavailable"
        SEMGREP_VERSION_UNAVAILABLE = "semgrep_version_unavailable"
        GITLEAKS_UNAVAILABLE = "gitleaks_unavailable"
        GITLEAKS_VERSION_UNAVAILABLE = "gitleaks_version_unavailable"
        HADOLINT_UNAVAILABLE = "hadolint_unavailable"
        HADOLINT_VERSION_UNAVAILABLE = "hadolint_version_unavailable"
        CHECKOV_UNAVAILABLE = "checkov_unavailable"
        CHECKOV_PARTIAL_SCOPE = "checkov_partial_scope"
        OSV_VERSION_UNAVAILABLE = "osv_version_unavailable"
        TRIVY_VERSION_UNAVAILABLE = "trivy_version_unavailable"
        DEPENDABOT_UNAVAILABLE = "dependabot_unavailable"
        SCANNER_DATABASE_FRESHNESS_UNVERIFIED = "scanner_database_freshness_unverified"
        SCANNER_DATABASE_CACHE_UNAVAILABLE = "scanner_database_cache_unavailable"
        REPOSITORY_SOURCE_CHANGED = "repository_source_changed"
        IMAGE_SCANNING_DISABLED = "image_scanning_disabled"
        IMAGE_SOURCE_MISSING = "image_source_missing"
        IMAGE_NOT_ALLOWLISTED = "image_not_allowlisted"
        IMAGE_SBOM_FAILED = "image_sbom_failed"
        IMAGE_FINDINGS_UNAVAILABLE = "image_findings_unavailable"
        IMAGE_SOURCE_CHANGED = "image_source_changed"
        CORRELATION_UNAVAILABLE = "correlation_unavailable"
        MANUALLY_RECOVERED = "manually_recovered"
        SCHEDULED_SOURCE_CHANGED = "scheduled_source_changed"
        WEB_AUTHORIZATION_INVALID = "web_authorization_invalid"
        WEB_PROBE_UNAVAILABLE = "web_probe_unavailable"
        SPECTRAL_UNAVAILABLE = "spectral_unavailable"
        IP_AUTHORIZATION_INVALID = "ip_authorization_invalid"
        IP_SCAN_UNAVAILABLE = "ip_scan_unavailable"

    asset = models.ForeignKey(
        "assets.Asset",
        on_delete=models.PROTECT,
        related_name="scan_runs",
    )
    project_version = models.ForeignKey(
        "assets.ProjectVersion",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="scan_runs",
    )
    scanner_name = models.CharField(max_length=128)
    scanner_version = models.CharField(max_length=128, blank=True)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.QUEUED,
    )
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error_summary = models.TextField(blank=True)
    warnings = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["asset", "status", "-created_at"]),
            models.Index(fields=["status", "-created_at"]),
        ]
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(finished_at__isnull=True)
                    | Q(started_at__isnull=True)
                    | Q(finished_at__gte=F("started_at"))
                ),
                name="scan_finished_after_start",
            )
        ]

    @property
    def duration_seconds(self) -> float | None:
        """Return elapsed seconds once both timestamps are present."""
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    def __str__(self) -> str:
        return f"{self.asset.name}: {self.scanner_name} ({self.status})"


class ScanSchedule(models.Model):
    """Explicit, per-asset authorization for recurring scans."""

    asset = models.OneToOneField(
        "assets.Asset", on_delete=models.CASCADE, related_name="scan_schedule"
    )
    enabled = models.BooleanField(default=False)
    activated_at = models.DateTimeField(null=True, blank=True)
    last_scan = models.ForeignKey(
        ScanRun, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    paused_reason = models.CharField(max_length=32, blank=True)
    source_snapshot = models.JSONField(default=dict)


class PortObservation(models.Model):
    """A bounded service observation, not an asserted vulnerability."""

    scan_run = models.ForeignKey(ScanRun, on_delete=models.CASCADE, related_name="ports")
    port = models.PositiveIntegerField()
    state = models.CharField(max_length=16)
    service = models.CharField(max_length=80, blank=True)
    product = models.CharField(max_length=128, blank=True)
    version = models.CharField(max_length=80, blank=True)
    detection = models.CharField(max_length=16, blank=True)

    class Meta:
        ordering = ["port"]
        constraints = [
            models.UniqueConstraint(fields=["scan_run", "port"], name="unique_scan_tcp_port")
        ]


class ReportAuditEntry(models.Model):
    """Audit metadata for a report released through MCP, never report content."""

    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    asset_id_value = models.PositiveBigIntegerField()
    scan_id_value = models.PositiveBigIntegerField(null=True)
    start = models.DateTimeField(null=True)
    end = models.DateTimeField(null=True)
    affected_status = models.CharField(max_length=24, blank=True)
    format = models.CharField(max_length=16)
    include_packages = models.BooleanField(default=False)
    include_evidence = models.BooleanField(default=False)
    include_licenses = models.BooleanField(default=False)
    include_project_metrics = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)


class ReportHistoryEntry(models.Model):
    """Report metadata; the rendered report itself is never persisted."""

    class Channel(models.TextChoices):
        DASHBOARD = "dashboard", "Dashboard"
        API = "api", "API"
        MCP = "mcp", "MCP"
        WORKFLOW = "workflow", "Workflow"

    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    asset_id_value = models.PositiveBigIntegerField()
    scan_id_value = models.PositiveBigIntegerField(null=True)
    start = models.DateTimeField(null=True)
    end = models.DateTimeField(null=True)
    affected_status = models.CharField(max_length=24, blank=True)
    format = models.CharField(max_length=16)
    include_packages = models.BooleanField(default=False)
    include_evidence = models.BooleanField(default=False)
    include_licenses = models.BooleanField(default=False)
    include_project_metrics = models.BooleanField(default=False)
    channel = models.CharField(max_length=16, choices=Channel.choices)
    created_at = models.DateTimeField()

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [models.Index(fields=["actor", "-created_at", "-id"])]
