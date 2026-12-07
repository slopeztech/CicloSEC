"""Durable notification events, project routes, and delivery history."""

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone


class NotificationRoute(models.Model):
    class Channel(models.TextChoices):
        EMAIL = "email", "Email"
        WEBHOOK = "webhook", "HTTPS webhook"

    class EventType(models.TextChoices):
        IMPORT_SUCCEEDED = "import_succeeded", "Import succeeded"
        NEW_VULNERABILITY = "new_vulnerability", "New vulnerability"
        POLICY_VIOLATION = "policy_violation", "Policy violation"
        PROVIDER_FAILURE = "provider_failure", "Provider failure"
        SOURCE_STALE = "source_stale", "Intelligence source stale"
        OUTBOX_BACKLOG = "outbox_backlog", "Notification outbox backlog"

    class Severity(models.TextChoices):
        ALL = "all", "All"
        LOW = "low", "Low and above"
        MEDIUM = "medium", "Medium and above"
        HIGH = "high", "High and above"
        CRITICAL = "critical", "Critical only"

    class SummaryInterval(models.TextChoices):
        NONE = "none", "Immediate"
        DAILY = "daily", "Daily summary"
        WEEKLY = "weekly", "Weekly summary"

    project = models.ForeignKey(
        "assets.Project",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="notification_routes",
    )
    name = models.CharField(max_length=128)
    channel = models.CharField(max_length=16, choices=Channel.choices)
    email_address = models.EmailField(blank=True)
    webhook_url_env = models.CharField(max_length=128, blank=True)
    webhook_url_secret_provider = models.CharField(max_length=32, blank=True)
    webhook_url_secret_name = models.CharField(max_length=256, blank=True)
    signing_secret_env = models.CharField(max_length=128, blank=True)
    signing_secret_provider = models.CharField(max_length=32, blank=True)
    signing_secret_name = models.CharField(max_length=256, blank=True)
    event_types = models.JSONField(default=list)
    minimum_severity = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.ALL,
    )
    summary_interval = models.CharField(
        max_length=8,
        choices=SummaryInterval.choices,
        default=SummaryInterval.NONE,
    )
    enabled = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="created_notification_routes",
    )
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="updated_notification_routes",
    )
    last_summary_at = models.DateTimeField(null=True, blank=True)
    next_summary_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["project_id", "name", "pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["project", "name"],
                name="unique_notification_route_project_name",
            ),
            models.UniqueConstraint(
                fields=["name"],
                condition=Q(project__isnull=True),
                name="unique_notification_global_route_name",
            ),
            models.CheckConstraint(
                condition=(
                    Q(
                        channel="email",
                        email_address__gt="",
                        webhook_url_env="",
                        webhook_url_secret_provider="",
                        webhook_url_secret_name="",
                        signing_secret_env="",
                        signing_secret_provider="",
                        signing_secret_name="",
                    )
                    | (
                        Q(channel="webhook", email_address="")
                        & (
                            Q(
                                webhook_url_env__gt="",
                                webhook_url_secret_provider="",
                                webhook_url_secret_name="",
                            )
                            | Q(
                                webhook_url_env="",
                                webhook_url_secret_provider__gt="",
                                webhook_url_secret_name__gt="",
                            )
                        )
                        & (
                            Q(
                                signing_secret_env__gt="",
                                signing_secret_provider="",
                                signing_secret_name="",
                            )
                            | Q(
                                signing_secret_env="",
                                signing_secret_provider__gt="",
                                signing_secret_name__gt="",
                            )
                        )
                    )
                ),
                name="notification_route_channel_destination",
            ),
        ]
        indexes = [models.Index(fields=["enabled", "next_summary_at"])]

    def __str__(self) -> str:
        return f"{self.name} ({self.channel})"


class NotificationEvent(models.Model):
    class Severity(models.TextChoices):
        INFORMATIONAL = "informational", "Informational"
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    event_type = models.CharField(
        max_length=32,
        choices=[(value, label) for value, label in NotificationRoute.EventType.choices]
        + [("summary", "Scheduled summary")],
    )
    project = models.ForeignKey(
        "assets.Project",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="notification_events",
    )
    dedupe_key = models.CharField(max_length=192, unique=True)
    severity = models.CharField(
        max_length=16,
        choices=Severity.choices,
        default=Severity.INFORMATIONAL,
    )
    payload = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["-created_at", "-pk"]
        indexes = [
            models.Index(fields=["project", "event_type", "-created_at"]),
            models.Index(fields=["event_type", "-created_at"]),
        ]


class NotificationDelivery(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        SENDING = "sending", "Sending"
        DELIVERED = "delivered", "Delivered"
        DEAD = "dead", "Dead letter"

    event = models.ForeignKey(
        NotificationEvent,
        on_delete=models.PROTECT,
        related_name="deliveries",
    )
    route = models.ForeignKey(
        NotificationRoute,
        on_delete=models.PROTECT,
        related_name="deliveries",
    )
    status = models.CharField(
        max_length=12,
        choices=Status.choices,
        default=Status.PENDING,
    )
    attempt_count = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    lease_until = models.DateTimeField(null=True, blank=True)
    last_error_code = models.CharField(max_length=40, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    delivered_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at", "pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["event", "route"],
                name="unique_notification_delivery_event_route",
            ),
        ]
        indexes = [
            models.Index(fields=["status", "next_attempt_at"]),
            models.Index(fields=["status", "lease_until"]),
        ]


class NotificationAttempt(models.Model):
    class Outcome(models.TextChoices):
        SUCCEEDED = "succeeded", "Succeeded"
        RETRYING = "retrying", "Retry scheduled"
        DEAD = "dead", "Dead letter"

    delivery = models.ForeignKey(
        NotificationDelivery,
        on_delete=models.PROTECT,
        related_name="attempts",
    )
    number = models.PositiveSmallIntegerField()
    outcome = models.CharField(max_length=12, choices=Outcome.choices)
    error_code = models.CharField(max_length=40, blank=True)
    attempted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["delivery_id", "number"]
        constraints = [
            models.UniqueConstraint(
                fields=["delivery", "number"],
                name="unique_notification_delivery_attempt",
            ),
        ]


class NotificationConnectionTest(models.Model):
    class Status(models.TextChoices):
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"

    route = models.ForeignKey(
        NotificationRoute,
        on_delete=models.PROTECT,
        related_name="connection_tests",
    )
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    status = models.CharField(max_length=12, choices=Status.choices)
    error_code = models.CharField(max_length=40, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
