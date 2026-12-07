"""Persisted workflow drafts and version-specific CI approvals."""

from typing import Any

from django.conf import settings
from django.core.validators import RegexValidator
from django.db import models
from django.db.models.functions import Lower


class Workflow(models.Model):
    project = models.ForeignKey(
        "assets.Project", on_delete=models.PROTECT, related_name="workflows"
    )
    alias = models.CharField(
        max_length=64,
        validators=[
            RegexValidator(
                regex=r"^[a-z][a-z0-9_-]*$",
                message="Use lowercase letters, digits, hyphens or underscores.",
            )
        ],
    )
    name = models.CharField(max_length=255)
    revision = models.PositiveIntegerField(default=1)
    schedule_interval_minutes = models.PositiveSmallIntegerField(null=True, blank=True)
    schedule_revision = models.PositiveIntegerField(null=True, blank=True)
    next_scheduled_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_schedule_status = models.CharField(max_length=32, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["alias"]
        constraints = [
            models.UniqueConstraint(Lower("alias"), name="unique_workflow_alias_casefold"),
            models.CheckConstraint(
                condition=(
                    models.Q(schedule_interval_minutes__isnull=True)
                    | models.Q(
                        schedule_interval_minutes__gte=5,
                        schedule_interval_minutes__lte=10080,
                    )
                ),
                name="workflow_schedule_interval_bounded",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(
                        schedule_interval_minutes__isnull=True,
                        schedule_revision__isnull=True,
                        next_scheduled_at__isnull=True,
                    )
                    | models.Q(
                        schedule_interval_minutes__isnull=False,
                        schedule_revision__gt=0,
                        next_scheduled_at__isnull=False,
                    )
                ),
                name="workflow_schedule_state_consistent",
            ),
        ]


class WorkflowVersionQuerySet(models.QuerySet["WorkflowVersion"]):
    def update(self, **kwargs: Any) -> int:
        raise ValueError("Workflow versions are immutable.")

    def delete(self) -> tuple[int, dict[str, int]]:
        raise ValueError("Workflow versions are immutable.")


class WorkflowVersion(models.Model):
    workflow = models.ForeignKey(Workflow, on_delete=models.PROTECT, related_name="versions")
    number = models.PositiveIntegerField()
    definition = models.JSONField()
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    objects = WorkflowVersionQuerySet.as_manager()

    class Meta:
        ordering = ["-number"]
        constraints = [
            models.UniqueConstraint(fields=["workflow", "number"], name="unique_workflow_version"),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.pk is not None and type(self).objects.filter(pk=self.pk).exists():
            raise ValueError("Workflow versions are immutable.")
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        raise ValueError("Workflow versions are immutable.")


class WorkflowApproval(models.Model):
    version = models.ForeignKey(WorkflowVersion, on_delete=models.PROTECT, related_name="approvals")
    identity = models.ForeignKey("assets.CIIdentity", on_delete=models.PROTECT, related_name="+")
    identity_revision = models.PositiveBigIntegerField()
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    approved_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["version", "identity", "identity_revision", "approved_by"],
                name="unique_workflow_approval",
            ),
        ]


class WorkflowRun(models.Model):
    class Channel(models.TextChoices):
        INTERNAL = "internal"
        MCP = "mcp"
        CI = "ci"
        SCHEDULED = "scheduled"

    class Status(models.TextChoices):
        RUNNING = "running"
        SUCCEEDED = "succeeded"
        FAILED = "failed"
        UNCERTAIN = "uncertain"

    version = models.ForeignKey(WorkflowVersion, on_delete=models.PROTECT, related_name="runs")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    channel = models.CharField(max_length=16, choices=Channel.choices, default=Channel.INTERNAL)
    ci_identity = models.ForeignKey(
        "assets.CIIdentity", on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    ci_approval = models.ForeignKey(
        WorkflowApproval, on_delete=models.PROTECT, null=True, blank=True, related_name="+"
    )
    ci_credential_revision = models.PositiveBigIntegerField(null=True, blank=True)
    ci_idempotency_key_sha256 = models.CharField(max_length=64, null=True, blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.RUNNING)
    created_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["ci_identity", "ci_idempotency_key_sha256"],
                condition=models.Q(channel="ci"),
                name="unique_ci_workflow_key",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(
                        channel="ci",
                        ci_identity__isnull=False,
                        ci_approval__isnull=False,
                        ci_credential_revision__isnull=False,
                        ci_idempotency_key_sha256__isnull=False,
                    )
                    | (
                        ~models.Q(channel="ci")
                        & models.Q(
                            ci_identity__isnull=True,
                            ci_approval__isnull=True,
                            ci_credential_revision__isnull=True,
                            ci_idempotency_key_sha256__isnull=True,
                        )
                    )
                ),
                name="workflow_ci_metadata_consistent",
            ),
        ]


class WorkflowStepRun(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending"
        RUNNING = "running"
        SUCCEEDED = "succeeded"
        FAILED = "failed"
        SKIPPED = "skipped"
        UNCERTAIN = "uncertain"

    run = models.ForeignKey(WorkflowRun, on_delete=models.PROTECT, related_name="steps")
    step_id = models.CharField(max_length=64)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    attempts = models.PositiveIntegerField(default=0)
    claim_token = models.UUIDField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "step_id"], name="unique_workflow_run_step")
        ]


class WorkflowScanAttempt(models.Model):
    step = models.ForeignKey(
        WorkflowStepRun, on_delete=models.PROTECT, related_name="scan_attempts"
    )
    number = models.PositiveIntegerField()
    scan = models.OneToOneField("scans.ScanRun", on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["step", "number"], name="unique_workflow_scan_attempt")
        ]


class WorkflowReportArtifact(models.Model):
    step = models.OneToOneField(
        WorkflowStepRun, on_delete=models.PROTECT, related_name="report_artifact"
    )
    asset = models.ForeignKey("assets.Asset", on_delete=models.PROTECT, related_name="+")
    format = models.CharField(max_length=16)
    content = models.BinaryField()
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)


class WorkflowPolicyResult(models.Model):
    step = models.OneToOneField(
        WorkflowStepRun, on_delete=models.PROTECT, related_name="policy_result"
    )
    scan = models.ForeignKey("scans.ScanRun", on_delete=models.PROTECT, related_name="+")
    outcome = models.CharField(max_length=16)
    execution_status = models.CharField(max_length=16)
    policy_count = models.PositiveIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)


class WorkflowSecretResult(models.Model):
    class DeliveryStatus(models.TextChoices):
        STARTED = "started"
        SUCCEEDED = "succeeded"
        UNCERTAIN = "uncertain"

    step = models.OneToOneField(
        WorkflowStepRun, on_delete=models.PROTECT, related_name="secret_result"
    )
    operation = models.CharField(max_length=16)
    provider = models.CharField(max_length=32)
    secret_name_sha256 = models.CharField(max_length=64)
    delivery_status = models.CharField(
        max_length=16, choices=DeliveryStatus.choices, default=DeliveryStatus.STARTED
    )
    created_at = models.DateTimeField(auto_now_add=True)


class WorkflowIntelligenceAttempt(models.Model):
    step = models.ForeignKey(
        WorkflowStepRun, on_delete=models.PROTECT, related_name="intelligence_attempts"
    )
    number = models.PositiveIntegerField()
    provider = models.CharField(max_length=32)
    reservation = models.ForeignKey(
        "intelligence.ManualSyncRequest", on_delete=models.PROTECT, null=True, related_name="+"
    )
    duplicate = models.BooleanField(default=False)
    current_task_id = models.UUIDField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["step", "number", "provider"], name="unique_workflow_sync_attempt"
            ),
            models.UniqueConstraint(
                fields=["reservation"],
                condition=models.Q(duplicate=False),
                name="unique_workflow_sync_owner",
            ),
        ]


class WorkflowIntelligenceDelivery(models.Model):
    attempt = models.ForeignKey(
        WorkflowIntelligenceAttempt, on_delete=models.PROTECT, related_name="deliveries"
    )
    task_id = models.UUIDField(unique=True)
