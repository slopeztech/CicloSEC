"""Normalized SBOM documents, software components, and dependency edges."""

from django.conf import settings
from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Lower


class SBOMDocument(models.Model):
    """Validated CycloneDX or SPDX JSON attached to a completed asset scan."""

    class Format(models.TextChoices):
        CYCLONEDX = "cyclonedx", "CycloneDX"
        SPDX = "spdx", "SPDX"

    scan_run = models.ForeignKey(
        "scans.ScanRun",
        on_delete=models.PROTECT,
        related_name="sbom_documents",
    )
    format = models.CharField(max_length=16, choices=Format.choices)
    format_version = models.CharField(max_length=32)
    checksum_sha256 = models.CharField(max_length=64)
    generated_at = models.DateTimeField()
    component_count = models.PositiveIntegerField(default=0)
    root_component_refs = models.JSONField(default=list, blank=True)
    payload = models.JSONField()
    original_payload = models.BinaryField(null=True, blank=True)
    original_checksum_sha256 = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-generated_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["scan_run", "format"],
                name="unique_scan_sbom_format",
            )
        ]
        indexes = [models.Index(fields=["format", "-generated_at"])]

    def __str__(self) -> str:
        return f"{self.scan_run}: {self.get_format_display()} {self.format_version}"


class SBOMService(models.Model):
    """A service declaration observed in one SBOM document."""

    sbom_document = models.ForeignKey(
        SBOMDocument,
        on_delete=models.CASCADE,
        related_name="services",
    )
    bom_ref = models.CharField(max_length=512)
    group = models.CharField(max_length=512, blank=True)
    name = models.CharField(max_length=512)
    version = models.CharField(max_length=512, blank=True)
    description = models.CharField(max_length=4000, blank=True)
    provider_name = models.CharField(max_length=512, blank=True)
    provider_urls = models.JSONField(default=list, blank=True)
    authenticated = models.BooleanField(null=True, blank=True)
    x_trust_boundary = models.BooleanField(null=True, blank=True)

    class Meta:
        ordering = ["name", "version", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["sbom_document", "bom_ref"],
                name="unique_sbom_service_reference",
            )
        ]
        indexes = [models.Index(fields=["sbom_document", "name"])]


class SBOMServiceEndpoint(models.Model):
    """A declared endpoint; stored without contacting or validating its host."""

    service = models.ForeignKey(
        SBOMService,
        on_delete=models.CASCADE,
        related_name="endpoints",
    )
    position = models.PositiveIntegerField()
    uri = models.CharField(max_length=2048)

    class Meta:
        ordering = ["service_id", "position", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["service", "position"],
                name="unique_sbom_service_endpoint_position",
            )
        ]


class SBOMServiceDataFlow(models.Model):
    """A classified data flow declared for one CycloneDX service."""

    service = models.ForeignKey(
        SBOMService,
        on_delete=models.CASCADE,
        related_name="data_flows",
    )
    position = models.PositiveIntegerField()
    flow = models.CharField(max_length=24, blank=True)
    classification = models.CharField(max_length=128, blank=True)
    source_refs = models.JSONField(default=list, blank=True)
    destination_refs = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["service_id", "position", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["service", "position"],
                name="unique_sbom_service_flow_position",
            )
        ]


class SBOMImport(models.Model):
    """Durable, idempotent request for an SBOM-only inventory import."""

    class Status(models.TextChoices):
        ACCEPTED = "accepted", "Accepted"
        PROCESSING = "processing", "Processing"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"
        CANCELLED = "cancelled", "Cancelled"

    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    asset = models.ForeignKey("assets.Asset", on_delete=models.PROTECT)
    project_version = models.ForeignKey("assets.ProjectVersion", on_delete=models.PROTECT)
    ci_identity = models.ForeignKey(
        "assets.CIIdentity", null=True, blank=True, on_delete=models.PROTECT
    )
    ci_credential_revision = models.PositiveBigIntegerField(null=True, blank=True)
    idempotency_key_sha256 = models.CharField(max_length=64)
    checksum_sha256 = models.CharField(max_length=64)
    format = models.CharField(max_length=16, choices=SBOMDocument.Format.choices)
    payload = models.BinaryField()
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.ACCEPTED)
    claim = models.UUIDField(null=True, blank=True)
    lease_until = models.DateTimeField(null=True, blank=True)
    error_code = models.CharField(max_length=32, blank=True)
    scan_run = models.OneToOneField(
        "scans.ScanRun", null=True, blank=True, on_delete=models.PROTECT, related_name="sbom_import"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["actor", "idempotency_key_sha256"],
                condition=Q(ci_identity__isnull=True),
                name="unique_actor_sbom_import_key",
            ),
            models.UniqueConstraint(
                fields=["ci_identity", "idempotency_key_sha256"],
                condition=Q(ci_identity__isnull=False),
                name="unique_ci_sbom_import_key",
            ),
            models.CheckConstraint(
                condition=(
                    Q(ci_identity__isnull=True, ci_credential_revision__isnull=True)
                    | Q(ci_identity__isnull=False, ci_credential_revision__isnull=False)
                ),
                name="sbom_import_ci_revision_consistent",
            ),
        ]
        indexes = [models.Index(fields=["status", "lease_until"])]


class Component(models.Model):
    """Normalized software package identity."""

    purl = models.CharField(max_length=2048, null=True, blank=True, unique=True)
    ecosystem = models.CharField(max_length=128, default="unknown")
    name = models.CharField(max_length=512)
    component_type = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["ecosystem", "name", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["ecosystem", "name"],
                condition=Q(purl__isnull=True),
                name="unique_component_without_purl",
            )
        ]
        indexes = [models.Index(fields=["ecosystem", "name"])]

    def __str__(self) -> str:
        return self.purl or f"{self.ecosystem}:{self.name}"


class ComponentOccurrence(models.Model):
    """A package version and location as observed in one SBOM."""

    class Relationship(models.TextChoices):
        DIRECT = "direct", "Direct"
        TRANSITIVE = "transitive", "Transitive"
        UNKNOWN = "unknown", "Unknown"

    sbom_document = models.ForeignKey(
        SBOMDocument,
        on_delete=models.CASCADE,
        related_name="occurrences",
    )
    component = models.ForeignKey(
        Component,
        on_delete=models.PROTECT,
        related_name="occurrences",
    )
    bom_ref = models.CharField(max_length=512)
    version = models.CharField(max_length=512, blank=True)
    relationship = models.CharField(
        max_length=16,
        choices=Relationship.choices,
        default=Relationship.UNKNOWN,
    )
    scope = models.CharField(max_length=64, blank=True)
    path = models.CharField(max_length=2048, blank=True)

    class Meta:
        ordering = ["component__name", "version", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["sbom_document", "bom_ref"],
                name="unique_sbom_component_reference",
            )
        ]
        indexes = [
            models.Index(fields=["component", "version"]),
            models.Index(fields=["sbom_document", "relationship"]),
        ]

    def __str__(self) -> str:
        return f"{self.component.name}@{self.version or 'unknown'}"


class ComponentDependency(models.Model):
    """A directed dependency edge between two occurrences in one SBOM."""

    sbom_document = models.ForeignKey(
        SBOMDocument,
        on_delete=models.CASCADE,
        related_name="dependencies",
    )
    source = models.ForeignKey(
        ComponentOccurrence,
        on_delete=models.CASCADE,
        related_name="outgoing_dependencies",
    )
    target = models.ForeignKey(
        ComponentOccurrence,
        on_delete=models.CASCADE,
        related_name="incoming_dependencies",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["sbom_document", "source", "target"],
                name="unique_sbom_dependency_edge",
            ),
            models.CheckConstraint(
                condition=~Q(source_id=F("target_id")),
                name="sbom_dependency_not_self_referential",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.source.bom_ref} -> {self.target.bom_ref}"


class LicenseCatalogSnapshot(models.Model):
    """Immutable SPDX identifier metadata from the locally installed catalog."""

    spdx_version = models.CharField(max_length=32)
    provider_version = models.CharField(max_length=32)
    checksum_sha256 = models.CharField(max_length=64, unique=True)
    source_url = models.URLField(max_length=2048)
    attribution = models.CharField(max_length=512)
    identifiers = models.JSONField(default=list)
    is_active = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_license_catalog_snapshots",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["is_active"],
                condition=Q(is_active=True),
                name="unique_active_license_catalog_snapshot",
            ),
        ]


class LicenseGroup(models.Model):
    """A user-maintained group of SPDX identifiers for later policy use."""

    name = models.CharField(max_length=100)
    description = models.CharField(max_length=512, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_license_groups",
    )
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="updated_license_groups",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "id"]
        constraints = [
            models.UniqueConstraint(Lower("name"), name="unique_license_group_name_casefold"),
        ]


class LicenseGroupMember(models.Model):
    group = models.ForeignKey(
        LicenseGroup,
        on_delete=models.CASCADE,
        related_name="members",
    )
    license_identifier = models.CharField(max_length=255)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="added_license_group_members",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["license_identifier", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["group", "license_identifier"],
                name="unique_license_group_member",
            ),
        ]


class ComponentLicenseDeclaration(models.Model):
    """A declared or missing component license with source and catalog evidence."""

    class Provenance(models.TextChoices):
        CYCLONEDX_ID = "cyclonedx_id", "CycloneDX license ID"
        CYCLONEDX_EXPRESSION = "cyclonedx_expression", "CycloneDX expression"
        CYCLONEDX_NAME = "cyclonedx_name", "CycloneDX custom name"
        SPDX_DECLARED = "spdx_declared", "SPDX licenseDeclared"
        NOT_DECLARED = "not_declared", "Not declared"

    class Status(models.TextChoices):
        VALID = "valid", "Recognized SPDX expression"
        CUSTOM = "custom", "Custom LicenseRef expression"
        UNKNOWN = "unknown", "Unknown or unrecognized"
        INVALID = "invalid", "Invalid expression"
        NO_ASSERTION = "no_assertion", "NOASSERTION"
        NONE = "none", "NONE"

    occurrence = models.ForeignKey(
        ComponentOccurrence,
        on_delete=models.CASCADE,
        related_name="license_declarations",
    )
    catalog_snapshot = models.ForeignKey(
        LicenseCatalogSnapshot,
        on_delete=models.PROTECT,
        related_name="declarations",
    )
    position = models.PositiveIntegerField(default=0)
    provenance = models.CharField(max_length=32, choices=Provenance.choices)
    source_location = models.CharField(max_length=512)
    raw_value = models.JSONField(null=True, blank=True)
    expression = models.TextField(blank=True)
    normalized_expression = models.TextField(blank=True)
    status = models.CharField(max_length=24, choices=Status.choices)
    license_identifiers = models.JSONField(default=list)
    unresolved_identifiers = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["occurrence_id", "position", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["occurrence", "position"],
                name="unique_occurrence_license_declaration_position",
            ),
        ]


class LicenseExportAuditEntry(models.Model):
    """Audit metadata for a license inventory export; never stores CSV contents."""

    class Channel(models.TextChoices):
        API = "API", "API"
        MCP = "MCP", "MCP"

    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="license_export_audit_entries",
    )
    asset = models.ForeignKey("assets.Asset", on_delete=models.PROTECT)
    sbom_document = models.ForeignKey(SBOMDocument, on_delete=models.PROTECT)
    sbom_checksum_sha256 = models.CharField(max_length=64)
    catalog_snapshot_checksums = models.JSONField(default=list)
    row_count = models.PositiveIntegerField()
    channel = models.CharField(max_length=16, choices=Channel.choices)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]


class VEXTrustedIssuer(models.Model):
    """Project-scoped public key allowlist for signed CycloneDX evidence."""

    project = models.ForeignKey(
        "assets.Project",
        on_delete=models.PROTECT,
        related_name="vex_trusted_issuers",
    )
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    name = models.CharField(max_length=128)
    key_id = models.CharField(max_length=256)
    public_key_pem = models.TextField()
    allowed_algorithms = models.JSONField(default=list)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["project_id", "name", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["project", "key_id"],
                name="unique_project_vex_issuer_key",
            ),
        ]


class VEXDocument(models.Model):
    """Verified provider document retained as evidence, not as a local decision."""

    class Profile(models.TextChoices):
        VEX = "vex", "VEX"
        VDR = "vdr", "VDR"

    class Channel(models.TextChoices):
        API = "API", "API"
        CI = "CI", "CI"
        MCP = "MCP", "MCP"
        UI = "UI", "UI"

    project = models.ForeignKey(
        "assets.Project",
        on_delete=models.PROTECT,
        related_name="vex_documents",
    )
    project_version = models.ForeignKey(
        "assets.ProjectVersion",
        on_delete=models.PROTECT,
        related_name="vex_documents",
    )
    issuer = models.ForeignKey(
        VEXTrustedIssuer,
        on_delete=models.PROTECT,
        related_name="documents",
    )
    imported_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="vex_documents",
    )
    ci_identity = models.ForeignKey(
        "assets.CIIdentity",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="vex_documents",
    )
    profile = models.CharField(max_length=8, choices=Profile.choices)
    spec_version = models.CharField(max_length=8)
    signature_algorithm = models.CharField(max_length=16)
    checksum_sha256 = models.CharField(max_length=64)
    payload = models.JSONField()
    channel = models.CharField(max_length=8, choices=Channel.choices)
    imported_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-imported_at", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["project_version", "checksum_sha256"],
                name="unique_project_vex_document_checksum",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(imported_by__isnull=False, ci_identity__isnull=True)
                    | models.Q(imported_by__isnull=True, ci_identity__isnull=False)
                ),
                name="vex_document_single_import_actor",
            ),
        ]
        indexes = [models.Index(fields=["project", "-imported_at"])]


class VEXStatement(models.Model):
    """One normalized vulnerability claim contained in a verified VEX/VDR."""

    class ReviewStatus(models.TextChoices):
        PENDING = "pending", "Pending review"
        ACCEPTED = "accepted", "Accepted as evidence"
        REJECTED = "rejected", "Rejected as evidence"

    document = models.ForeignKey(
        VEXDocument,
        on_delete=models.CASCADE,
        related_name="statements",
    )
    position = models.PositiveIntegerField()
    vulnerability_id = models.CharField(max_length=255)
    affected_purls = models.JSONField(default=list)
    state = models.CharField(max_length=32, blank=True)
    justification = models.CharField(max_length=64, blank=True)
    raw_vulnerability = models.JSONField()
    review_status = models.CharField(
        max_length=16,
        choices=ReviewStatus.choices,
        default=ReviewStatus.PENDING,
    )
    conflict = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["document_id", "position", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["document", "position"],
                name="unique_vex_statement_position",
            ),
        ]
        indexes = [
            models.Index(fields=["vulnerability_id", "review_status"]),
            models.Index(fields=["document", "conflict"]),
        ]


class VEXReviewEvent(models.Model):
    """Append-only human disposition of a provider statement as evidence."""

    statement = models.ForeignKey(
        VEXStatement,
        on_delete=models.PROTECT,
        related_name="review_events",
    )
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    status = models.CharField(max_length=16, choices=VEXStatement.ReviewStatus.choices)
    rationale = models.TextField(max_length=4000)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]


class VEXExportAuditEntry(models.Model):
    """Audit record for explicitly selected, unsigned VEX/VDR exports."""

    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    project = models.ForeignKey("assets.Project", on_delete=models.PROTECT)
    project_version = models.ForeignKey("assets.ProjectVersion", on_delete=models.PROTECT)
    profile = models.CharField(max_length=8, choices=VEXDocument.Profile.choices)
    spec_version = models.CharField(max_length=8)
    checksum_sha256 = models.CharField(max_length=64)
    selected_statement_ids = models.JSONField(default=list)
    channel = models.CharField(max_length=8, choices=VEXDocument.Channel.choices)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
