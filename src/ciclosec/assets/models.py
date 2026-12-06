"""Registered CicloSec assets."""

import re

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone

ENVIRONMENT_VARIABLE_NAME = RegexValidator(
    regex=re.compile(r"^[A-Z_][A-Z0-9_]*$"),
    message="Use an environment variable name, not a credential value.",
)


class Asset(models.Model):
    """A technology asset registered for security monitoring."""

    class Kind(models.TextChoices):
        REPOSITORY = "repository", "Repository"
        CONTAINER_IMAGE = "container_image", "Container image"
        DOMAIN = "domain", "Dominio"
        WEB_SERVICE = "web_service", "Servicio web"
        IP_ADDRESS = "ip_address", "Dirección IP"

    class Environment(models.TextChoices):
        PRODUCTION = "production", "Production"
        STAGING = "staging", "Staging"
        DEVELOPMENT = "development", "Development"
        TEST = "test", "Test"
        LOCAL = "local", "Local"
        UNKNOWN = "unknown", "Unknown"

    class Exposure(models.TextChoices):
        INTERNET_FACING = "internet_facing", "Internet facing"
        INTERNAL = "internal", "Internal"
        UNKNOWN = "unknown", "Unknown"

    id = models.BigAutoField(primary_key=True)
    name = models.CharField(max_length=255)
    kind = models.CharField(max_length=32, choices=Kind.choices)
    environment = models.CharField(
        max_length=16,
        choices=Environment.choices,
        default=Environment.UNKNOWN,
    )
    exposure = models.CharField(
        max_length=24,
        choices=Exposure.choices,
        default=Exposure.UNKNOWN,
    )
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "id"]
        indexes = [
            models.Index(fields=["kind", "enabled"]),
            models.Index(fields=["environment", "exposure"]),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_kind_display()})"


class Repository(models.Model):
    """GitHub repository configuration linked to an asset."""

    class Provider(models.TextChoices):
        GITHUB = "github", "GitHub"

    asset = models.OneToOneField(
        Asset,
        on_delete=models.CASCADE,
        related_name="repository",
    )
    provider = models.CharField(
        max_length=16,
        choices=Provider.choices,
        default=Provider.GITHUB,
    )
    owner = models.CharField(max_length=255)
    repository_name = models.CharField(max_length=255)
    ref = models.CharField(max_length=255, default="main")
    credential_env = models.CharField(
        max_length=128,
        blank=True,
        validators=[ENVIRONMENT_VARIABLE_NAME],
    )
    source_revision = models.PositiveBigIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["provider", "owner", "repository_name", "ref"],
                name="unique_repository_ref",
            )
        ]

    def clean(self) -> None:
        if self.asset_id and self.asset.kind != Asset.Kind.REPOSITORY:
            raise ValidationError({"asset": "Repository details require a repository asset."})
        super().clean()

    def __str__(self) -> str:
        return f"{self.owner}/{self.repository_name}@{self.ref}"


class ContainerImage(models.Model):
    """Container image reference and the digest last resolved for it."""

    asset = models.OneToOneField(
        Asset,
        on_delete=models.CASCADE,
        related_name="container_image",
    )
    image_reference = models.CharField(max_length=512, unique=True)
    resolved_digest = models.CharField(max_length=128, blank=True)
    digest_resolved_at = models.DateTimeField(null=True, blank=True)
    source_revision = models.PositiveBigIntegerField(default=0)

    def clean(self) -> None:
        if self.asset_id and self.asset.kind != Asset.Kind.CONTAINER_IMAGE:
            raise ValidationError({"asset": "Image details require a container image asset."})
        super().clean()

    def __str__(self) -> str:
        return self.image_reference


class WebTarget(models.Model):
    """A domain or web service and its current proof of control."""

    class Method(models.TextChoices):
        DNS = "dns", "DNS TXT"
        HTTPS = "https", "HTTPS file"

    asset = models.OneToOneField(Asset, on_delete=models.CASCADE, related_name="web_target")
    host = models.CharField(max_length=253)
    scheme = models.CharField(max_length=5, blank=True)
    port = models.PositiveIntegerField(null=True, blank=True)
    path_scope = models.CharField(max_length=1024, blank=True)
    source_revision = models.PositiveBigIntegerField(default=0)
    challenge = models.CharField(max_length=128, blank=True)
    openapi_revision = models.PositiveBigIntegerField(default=0)
    challenge_method = models.CharField(max_length=5, choices=Method.choices, blank=True)
    challenge_expires_at = models.DateTimeField(null=True, blank=True)
    verified_at = models.DateTimeField(null=True, blank=True)
    verified_until = models.DateTimeField(null=True, blank=True)
    verified_method = models.CharField(max_length=5, choices=Method.choices, blank=True)

    @property
    def is_verified(self) -> bool:
        return (
            self.verified_at is not None
            and self.verified_until is not None
            and self.verified_at <= timezone.now() < self.verified_until
        )

    def __str__(self) -> str:
        return self.host


class OpenAPIDocument(models.Model):
    """Private, explicitly uploaded OpenAPI document for offline linting."""

    target = models.OneToOneField(WebTarget, on_delete=models.CASCADE, related_name="openapi")
    content = models.BinaryField()
    sha256 = models.CharField(max_length=64)
    target_revision = models.PositiveBigIntegerField()
    uploaded_at = models.DateTimeField(auto_now=True)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)


class IPTarget(models.Model):
    """A single public IP and explicitly approved TCP scan scope."""

    asset = models.OneToOneField(Asset, on_delete=models.CASCADE, related_name="ip_target")
    address = models.GenericIPAddressField(unique=True, unpack_ipv4=False)
    ports = models.JSONField(default=list)
    max_ports = models.PositiveIntegerField(default=32)
    timeout_seconds = models.PositiveIntegerField(default=300)
    interval_seconds = models.PositiveIntegerField(default=3600)
    port_delay_seconds = models.PositiveIntegerField(default=1)
    source_revision = models.PositiveBigIntegerField(default=0)
    authorized_at = models.DateTimeField(null=True, blank=True)
    authorized_until = models.DateTimeField(null=True, blank=True)
    authorization_reference = models.CharField(max_length=128, blank=True)

    @property
    def is_authorized(self) -> bool:
        return (
            self.authorized_at is not None
            and self.authorized_until is not None
            and self.authorized_at <= timezone.now() < self.authorized_until
        )


class IPAuthorizationEvent(models.Model):
    """Auditable administrative attestation; it is not technical proof of ownership."""

    asset = models.ForeignKey(Asset, on_delete=models.SET_NULL, null=True, related_name="+")
    asset_id_snapshot = models.PositiveBigIntegerField()
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    address = models.GenericIPAddressField()
    source_revision = models.PositiveBigIntegerField()
    outcome = models.CharField(max_length=24)
    reference = models.CharField(max_length=128, blank=True)
    scope = models.JSONField(default=dict)
    scope_sha256 = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    authorized_until = models.DateTimeField(null=True, blank=True)


class IPScanRateLimit(models.Model):
    """Persistent per-address admission limit, independent of asset deletion."""

    address = models.GenericIPAddressField(unique=True, unpack_ipv4=False)
    next_allowed_at = models.DateTimeField()


class WebVerificationEvent(models.Model):
    """Audit history without challenge tokens."""

    class Outcome(models.TextChoices):
        CHALLENGE = "challenge", "Desafío creado"
        VERIFIED = "verified", "Verificado"
        MISMATCH = "mismatch", "Desafío no encontrado"
        ERROR = "error", "Comprobación no disponible"
        STALE = "stale", "Desafío cambiado o caducado"
        SOURCE_CHANGED = "source_changed", "Fuente modificada"

    asset = models.ForeignKey(
        Asset, on_delete=models.SET_NULL, null=True, related_name="verification_events"
    )
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    asset_id_snapshot = models.PositiveBigIntegerField()
    host = models.CharField(max_length=253)
    source_revision = models.PositiveBigIntegerField()
    method = models.CharField(max_length=5, choices=WebTarget.Method.choices, blank=True)
    outcome = models.CharField(max_length=20, choices=Outcome.choices)
    created_at = models.DateTimeField(auto_now_add=True)
    verified_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
