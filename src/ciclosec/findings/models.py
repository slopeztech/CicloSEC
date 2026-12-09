"""Persisted scanner evidence associated with an asset and scan run."""

from typing import Any

from django.conf import settings
from django.db import models
from django.utils import timezone


class Finding(models.Model):
    """A redacted, package-level vulnerability or secret-detection result."""

    class Source(models.TextChoices):
        CONTINUOUS_INTELLIGENCE = "continuous_intelligence", "Continuous intelligence"
        OSV_SCANNER = "osv_scanner", "OSV-Scanner"
        TRIVY = "trivy", "Trivy"
        GITHUB_DEPENDABOT = "github_dependabot", "GitHub Dependabot"
        RUFF = "ruff", "Ruff"
        SEMGREP = "semgrep", "Semgrep"
        GITLEAKS = "gitleaks", "Gitleaks"
        HADOLINT = "hadolint", "Hadolint"
        CHECKOV = "checkov", "Checkov"
        WEB_POSTURE = "web_posture", "Web posture"
        SPECTRAL = "spectral", "Spectral"

    class Kind(models.TextChoices):
        VULNERABILITY = "vulnerability", "Vulnerability"
        SECRET = "secret", "Secret"
        CODE_QUALITY = "code_quality", "Code quality"
        CODE_SECURITY = "code_security", "Code security"

    class AffectedStatus(models.TextChoices):
        CONFIRMED = "confirmed", "Confirmed affected"
        POTENTIAL = "potential", "Potentially affected"
        NOT_AFFECTED = "not_affected", "Not affected"
        NOT_APPLICABLE = "not_applicable", "Not applicable"
        PENDING_VERIFICATION = "pending_verification", "Pending verification"

    class Confidence(models.TextChoices):
        HIGH = "high", "High"
        MEDIUM = "medium", "Medium"
        LOW = "low", "Low"
        UNKNOWN = "unknown", "Unknown"

    scan_run = models.ForeignKey(
        "scans.ScanRun",
        on_delete=models.CASCADE,
        related_name="findings",
    )
    asset = models.ForeignKey(
        "assets.Asset",
        on_delete=models.CASCADE,
        related_name="findings",
    )
    component_occurrence = models.ForeignKey(
        "inventory.ComponentOccurrence",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings",
    )
    vulnerability = models.ForeignKey(
        "intelligence.Vulnerability",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings",
    )
    identity = models.ForeignKey(
        "FindingIdentity",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings",
    )
    source = models.CharField(max_length=32, choices=Source.choices)
    kind = models.CharField(max_length=24, choices=Kind.choices)
    fingerprint = models.CharField(max_length=64)
    external_id = models.CharField(max_length=255, blank=True)
    package_name = models.CharField(max_length=512, blank=True)
    package_version = models.CharField(max_length=512, blank=True)
    severity = models.CharField(max_length=24, blank=True)
    title = models.CharField(max_length=1024, blank=True)
    affected_range = models.TextField(blank=True)
    fixed_version = models.CharField(max_length=512, blank=True)
    source_path = models.CharField(max_length=2048, blank=True)
    line_number = models.PositiveIntegerField(null=True, blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    affected_status = models.CharField(
        max_length=24,
        choices=AffectedStatus.choices,
        default=AffectedStatus.PENDING_VERIFICATION,
    )
    confidence = models.CharField(
        max_length=16,
        choices=Confidence.choices,
        default=Confidence.UNKNOWN,
    )
    evaluated_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["severity", "external_id", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["scan_run", "fingerprint"],
                name="unique_scan_finding_fingerprint",
            )
        ]
        indexes = [
            models.Index(fields=["asset", "kind", "severity"]),
            models.Index(fields=["vulnerability", "source"]),
            models.Index(
                fields=["asset", "source", "kind", "fingerprint", "-scan_run", "-id"],
                name="finding_obs_latest_idx",
            ),
        ]

    def __str__(self) -> str:
        identifier = self.external_id or self.title or self.kind
        return f"{self.asset.name}: {identifier}"


class FindingIdentity(models.Model):
    """Project-scoped identity for an exact vulnerable component and advisory."""

    project = models.ForeignKey(
        "assets.Project",
        on_delete=models.PROTECT,
        related_name="finding_identities",
    )
    identity_sha256 = models.CharField(max_length=64)
    canonical_vulnerability_id = models.CharField(max_length=255)
    component_purl = models.CharField(max_length=2048)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project", "identity_sha256"],
                name="unique_project_finding_identity",
            ),
        ]
        indexes = [models.Index(fields=["project", "canonical_vulnerability_id"])]


class RiskAssessment(models.Model):
    """Versioned, explainable risk priority for one finding."""

    class Level(models.TextChoices):
        CRITICAL = "critical", "Critical"
        HIGH = "high", "High"
        MEDIUM = "medium", "Medium"
        LOW = "low", "Low"
        INFORMATIONAL = "informational", "Informational"
        UNKNOWN = "unknown", "Unknown"

    finding = models.OneToOneField(
        Finding,
        on_delete=models.CASCADE,
        related_name="risk_assessment",
    )
    score = models.PositiveSmallIntegerField(null=True, blank=True)
    level = models.CharField(
        max_length=16,
        choices=Level.choices,
        default=Level.UNKNOWN,
    )
    policy_version = models.CharField(max_length=32)
    factors = models.JSONField(default=dict, blank=True)
    explanation = models.TextField()
    assessed_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(score__isnull=True) | models.Q(score__lte=100),
                name="risk_assessment_score_at_most_100",
            )
        ]

    def __str__(self) -> str:
        return f"{self.finding}: {self.level} ({self.policy_version})"


class FindingDecision(models.Model):
    """Human review state kept separate from the technical finding result."""

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        ASSIGNED = "assigned", "Assigned"
        ACCEPTED_RISK = "accepted_risk", "Accepted risk"
        FALSE_POSITIVE = "false_positive", "False positive"
        CLOSED = "closed", "Closed"

    class JustificationType(models.TextChoices):
        ACCEPTED_RISK = "accepted_risk", "Accepted risk"
        FALSE_POSITIVE = "false_positive", "False positive"
        MITIGATED = "mitigated", "Mitigated"
        NOT_APPLICABLE = "not_applicable", "Not applicable"
        DUPLICATE = "duplicate", "Duplicate"
        OTHER = "other", "Other"

    finding = models.OneToOneField(
        Finding,
        on_delete=models.CASCADE,
        related_name="decision",
    )
    identity = models.ForeignKey(
        FindingIdentity,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="decisions",
    )
    status = models.CharField(
        max_length=24,
        choices=Status.choices,
        default=Status.OPEN,
    )
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="+",
    )
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    reason = models.TextField()
    justification_type = models.CharField(
        max_length=24,
        choices=JustificationType.choices,
        default=JustificationType.OTHER,
    )
    comment = models.TextField(blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)


class FindingDecisionEvent(models.Model):
    """Immutable audit history for a human finding decision."""

    class EventType(models.TextChoices):
        DECISION = "decision", "Decision"
        APPROVAL = "approval", "Approval"
        REVOCATION = "revocation", "Revocation"

    finding = models.ForeignKey(
        Finding,
        on_delete=models.CASCADE,
        related_name="decision_events",
    )
    identity = models.ForeignKey(
        FindingIdentity,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="review_events",
    )
    event_type = models.CharField(
        max_length=16,
        choices=EventType.choices,
        default=EventType.DECISION,
    )
    status = models.CharField(
        max_length=24,
        choices=FindingDecision.Status.choices,
    )
    justification_type = models.CharField(
        max_length=24,
        choices=FindingDecision.JustificationType.choices,
        default=FindingDecision.JustificationType.OTHER,
    )
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="+",
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    reason = models.TextField()
    comment = models.TextField(blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class SecurityPolicy(models.Model):
    """A named policy scope whose immutable versions are evaluated against scans."""

    class Scope(models.TextChoices):
        GLOBAL = "global", "Global"
        PROJECT = "project", "Project"
        TAG = "tag", "Project tag"

    name = models.CharField(max_length=128)
    scope = models.CharField(max_length=16, choices=Scope.choices)
    project = models.ForeignKey(
        "assets.Project",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="security_policies",
    )
    tag = models.ForeignKey(
        "assets.ProjectTag",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="security_policies",
    )
    enabled = models.BooleanField(default=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="created_security_policies",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["scope", "name", "id"]
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(scope="global", project__isnull=True, tag__isnull=True)
                    | models.Q(scope="project", project__isnull=False, tag__isnull=True)
                    | models.Q(scope="tag", project__isnull=True, tag__isnull=False)
                ),
                name="security_policy_scope_target_consistent",
            ),
        ]


class SecurityPolicyVersion(models.Model):
    """Immutable rule set; changing a policy always creates a new version."""

    policy = models.ForeignKey(
        SecurityPolicy, on_delete=models.PROTECT, related_name="versions"
    )
    version = models.PositiveIntegerField()
    rules = models.JSONField(default=dict)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="created_security_policy_versions",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["policy_id", "-version"]
        constraints = [
            models.UniqueConstraint(
                fields=["policy", "version"], name="unique_security_policy_version"
            ),
            models.CheckConstraint(
                condition=models.Q(version__gte=1), name="policy_version_positive"
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.pk is not None and type(self).objects.filter(pk=self.pk).exists():
            raise ValueError("Security policy versions are immutable.")
        super().save(*args, **kwargs)


class SecurityPolicyException(models.Model):
    """Auditable, time-limited exception tied to one immutable policy version."""

    class Scope(models.TextChoices):
        PROJECT = "project", "Project"
        ASSET = "asset", "Asset"
        COMPONENT = "component", "Component PURL"

    policy_version = models.ForeignKey(
        SecurityPolicyVersion,
        on_delete=models.PROTECT,
        related_name="exceptions",
    )
    rule_id = models.CharField(max_length=64)
    scope = models.CharField(max_length=16, choices=Scope.choices)
    project = models.ForeignKey(
        "assets.Project",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="security_policy_exceptions",
    )
    asset = models.ForeignKey(
        "assets.Asset",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="security_policy_exceptions",
    )
    component_purl = models.CharField(max_length=2048, blank=True)
    reason = models.TextField()
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="created_security_policy_exceptions",
    )
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["expires_at", "id"]
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(
                        scope="project",
                        project__isnull=False,
                        asset__isnull=True,
                        component_purl="",
                    )
                    | models.Q(
                        scope="asset",
                        project__isnull=True,
                        asset__isnull=False,
                        component_purl="",
                    )
                    | models.Q(
                        scope="component",
                        project__isnull=False,
                        asset__isnull=True,
                    )
                ),
                name="security_policy_exception_scope_consistent",
            ),
        ]


class SecurityPolicyEvaluation(models.Model):
    """Stable result for a policy version and immutable scan input fingerprint."""

    class Outcome(models.TextChoices):
        PASS = "pass", "Pass"
        WARN = "warn", "Warn"
        FAIL = "fail", "Fail"
        UNKNOWN = "unknown", "Unknown"

    policy_version = models.ForeignKey(
        SecurityPolicyVersion,
        on_delete=models.PROTECT,
        related_name="evaluations",
    )
    asset = models.ForeignKey(
        "assets.Asset",
        on_delete=models.PROTECT,
        related_name="security_policy_evaluations",
    )
    scan_run = models.ForeignKey(
        "scans.ScanRun",
        on_delete=models.PROTECT,
        related_name="security_policy_evaluations",
    )
    input_sha256 = models.CharField(max_length=64)
    outcome = models.CharField(max_length=16, choices=Outcome.choices)
    execution_status = models.CharField(
        max_length=16,
        choices=[("complete", "Complete"), ("partial", "Partial")],
    )
    summary = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["policy_version", "scan_run", "input_sha256"],
                name="unique_policy_evaluation_input",
            ),
        ]
        indexes = [models.Index(fields=["asset", "outcome", "-created_at"])]


class SecurityPolicyViolation(models.Model):
    """Normalized rule result and evidence retained for policy review."""

    class Outcome(models.TextChoices):
        PASS = "pass", "Pass"
        WARN = "warn", "Warn"
        FAIL = "fail", "Fail"
        UNKNOWN = "unknown", "Unknown"

    class State(models.TextChoices):
        CLEAR = "clear", "Clear"
        TRIGGERED = "triggered", "Triggered"
        UNKNOWN = "unknown", "Unknown"
        EXCEPTED = "excepted", "Excepted"

    evaluation = models.ForeignKey(
        SecurityPolicyEvaluation,
        on_delete=models.CASCADE,
        related_name="violations",
    )
    rule_id = models.CharField(max_length=64)
    outcome = models.CharField(max_length=16, choices=Outcome.choices)
    state = models.CharField(max_length=16, choices=State.choices)
    evidence = models.JSONField(default=list)
    exception = models.ForeignKey(
        SecurityPolicyException,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="violations",
    )

    class Meta:
        ordering = ["rule_id"]
        constraints = [
            models.UniqueConstraint(
                fields=["evaluation", "rule_id"], name="unique_policy_result_per_rule"
            ),
        ]


class PolicyViolationReview(models.Model):
    """Human disposition of a policy violation, separate from its evaluation."""

    violation = models.OneToOneField(
        SecurityPolicyViolation,
        on_delete=models.CASCADE,
        related_name="review",
    )
    status = models.CharField(
        max_length=24,
        choices=FindingDecision.Status.choices,
        default=FindingDecision.Status.OPEN,
    )
    justification_type = models.CharField(
        max_length=24,
        choices=FindingDecision.JustificationType.choices,
        default=FindingDecision.JustificationType.OTHER,
    )
    reason = models.TextField()
    comment = models.TextField(blank=True)
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="assigned_policy_violation_reviews",
    )
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="policy_violation_reviews",
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_expired(self) -> bool:
        return self.expires_at is not None and self.expires_at <= timezone.now()

    @property
    def effective_status(self) -> str:
        return FindingDecision.Status.OPEN if self.is_expired else self.status


class PolicyViolationReviewEvent(models.Model):
    """Immutable approval, revocation, and review history for a policy violation."""

    violation = models.ForeignKey(
        SecurityPolicyViolation,
        on_delete=models.CASCADE,
        related_name="review_events",
    )
    event_type = models.CharField(
        max_length=16,
        choices=FindingDecisionEvent.EventType.choices,
        default=FindingDecisionEvent.EventType.DECISION,
    )
    status = models.CharField(
        max_length=24,
        choices=FindingDecision.Status.choices,
    )
    justification_type = models.CharField(
        max_length=24,
        choices=FindingDecision.JustificationType.choices,
        default=FindingDecision.JustificationType.OTHER,
    )
    reason = models.TextField()
    comment = models.TextField(blank=True)
    assignee = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="+",
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
