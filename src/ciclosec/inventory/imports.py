"""Durable SBOM imports with administrator or scoped CI authorization."""

import hashlib
import re
import uuid
from datetime import timedelta

from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.ci_identities import authenticate_ci_identity, lock_ci_identity
from ciclosec.assets.models import Asset, CIIdentity, ProjectVersion
from ciclosec.assets.portfolio import Channel, _audit, _lock_administrator
from ciclosec.findings.models import SecurityPolicy
from ciclosec.findings.tasks import evaluate_security_policy_scan_task
from ciclosec.inventory.models import SBOMDocument, SBOMImport
from ciclosec.inventory.sbom import (
    MAX_SBOM_SIZE_BYTES,
    ParsedSBOM,
    SBOMValidationError,
    _persist_parsed_sbom,
    export_original_sbom,
    parse_sbom,
)
from ciclosec.notifications.models import NotificationRoute
from ciclosec.notifications.services import record_event
from ciclosec.scans.models import ScanRun

_KEY_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_LEASE = timedelta(minutes=20)
MAX_ACTIVE_IMPORTS = 10


class ImportConflict(ValueError):
    """An idempotency key was reused for a different request."""


class ImportQueueFull(ValueError):
    """The bounded import queue has no available capacity."""


@transaction.atomic
def create_import(
    *, actor_id: int, asset_id: int, version_id: int, idempotency_key: str,
    sbom_format: str, payload: bytes, channel: Channel = "API",
) -> SBOMImport:
    _lock_administrator(actor_id)
    return _create_import(
        actor_id=actor_id, asset_id=asset_id, version_id=version_id,
        idempotency_key=idempotency_key, sbom_format=sbom_format, payload=payload,
        identity=None, channel=channel,
    )


@transaction.atomic
def create_ci_import(
    *, token: str, project_id: int, asset_id: int, version_id: int, idempotency_key: str,
    sbom_format: str, payload: bytes,
) -> SBOMImport:
    identity = authenticate_ci_identity(token, project_id, "import_sbom")
    return _create_import(
        actor_id=identity.created_by_id, asset_id=asset_id, version_id=version_id,
        idempotency_key=idempotency_key, sbom_format=sbom_format, payload=payload,
        identity=identity, channel="API",
    )


def _create_import(
    *, actor_id: int, asset_id: int, version_id: int, idempotency_key: str,
    sbom_format: str, payload: bytes, identity: CIIdentity | None, channel: Channel,
) -> SBOMImport:
    if not _KEY_PATTERN.fullmatch(idempotency_key):
        raise ValidationError({"idempotency_key": "Invalid idempotency key."})
    if sbom_format not in SBOMDocument.Format.values:
        raise ValidationError({"format": "Unsupported SBOM format."})
    if not isinstance(payload, bytes) or not 0 < len(payload) <= MAX_SBOM_SIZE_BYTES:
        raise ValidationError({"payload": "SBOM must be nonempty and within the size limit."})
    key_hash = hashlib.sha256(idempotency_key.encode("ascii")).hexdigest()
    checksum = hashlib.sha256(payload).hexdigest()
    existing = SBOMImport.objects.filter(
        actor_id=actor_id, ci_identity=identity, idempotency_key_sha256=key_hash
    ).first()
    if existing is not None:
        if (
            existing.asset_id != asset_id or existing.project_version_id != version_id
            or existing.format != sbom_format or existing.checksum_sha256 != checksum
        ):
            raise ImportConflict("Idempotency key was already used for a different import.")
        return existing
    if SBOMImport.objects.filter(
        status__in=[SBOMImport.Status.ACCEPTED, SBOMImport.Status.PROCESSING]
    ).count() >= MAX_ACTIVE_IMPORTS:
        raise ImportQueueFull("The import queue is full.")
    asset = Asset.objects.select_for_update().get(pk=asset_id)
    version = ProjectVersion.objects.select_related("project").get(pk=version_id)
    if (
        asset.project_id != version.project_id or version.archived or version.project.archived
        or (identity is not None and asset.project_id != identity.project_id)
    ):
        raise ValidationError({"version": "An active version of the asset's project is required."})
    job = SBOMImport.objects.create(
        actor_id=actor_id, asset=asset, project_version=version, idempotency_key_sha256=key_hash,
        checksum_sha256=checksum, format=sbom_format, payload=payload, ci_identity=identity,
        ci_credential_revision=identity.credential_revision if identity is not None else None,
    )
    _audit_import(job, ADDITION, channel=channel)
    return job


def _audit_import(
    job: SBOMImport, action: int, *, operation: str = "import", channel: Channel | None = None,
) -> None:
    if job.ci_identity_id is None and channel is not None:
        _audit(job.actor_id, job, action, channel)
    else:
        LogEntry.objects.create(
            user_id=job.actor_id,
            content_type=ContentType.objects.get_for_model(job),
            object_id=str(job.pk),
            object_repr=f"SBOM import #{job.pk}",
            action_flag=action,
            change_message=(
                f"CI identity #{job.ci_identity_id} SBOM {operation}"
                if job.ci_identity_id is not None else f"SBOM {operation} processing"
            ),
        )


@transaction.atomic
def claim_import(import_id: int) -> uuid.UUID | None:
    job = SBOMImport.objects.select_for_update().get(pk=import_id)
    now = timezone.now()
    if job.status == SBOMImport.Status.PROCESSING:
        if job.lease_until is None or job.lease_until > now:
            return None
    elif job.status != SBOMImport.Status.ACCEPTED:
        return None
    claim = uuid.uuid4()
    job.status = SBOMImport.Status.PROCESSING
    job.claim = claim
    job.lease_until = now + _LEASE
    job.save(update_fields=["status", "claim", "lease_until", "updated_at"])
    return claim


@transaction.atomic
def _fail_import(import_id: int, claim: uuid.UUID, code: str) -> None:
    job = SBOMImport.objects.select_for_update().get(pk=import_id)
    if job.status == SBOMImport.Status.PROCESSING and job.claim == claim:
        job.status = SBOMImport.Status.FAILED
        job.error_code = code
        job.claim = None
        job.lease_until = None
        job.save(update_fields=["status", "error_code", "claim", "lease_until", "updated_at"])


def complete_import(import_id: int, claim: uuid.UUID, parsed: ParsedSBOM) -> bool:
    try:
        return _complete_import(import_id, claim, parsed)
    except PermissionDenied:
        _fail_import(import_id, claim, "authorization_revoked")
        return False


@transaction.atomic
def _complete_import(import_id: int, claim: uuid.UUID, parsed: ParsedSBOM) -> bool:
    snapshot = SBOMImport.objects.values(
        "actor_id", "ci_identity_id", "ci_credential_revision", "project_version__project_id"
    ).get(pk=import_id)
    if snapshot["ci_identity_id"] is None:
        _lock_administrator(snapshot["actor_id"])
    else:
        lock_ci_identity(
            snapshot["ci_identity_id"], snapshot["project_version__project_id"], "import_sbom",
            revision=snapshot["ci_credential_revision"],
        )
    job = SBOMImport.objects.select_for_update().get(pk=import_id)
    if job.status != SBOMImport.Status.PROCESSING or job.claim != claim:
        return False
    asset = Asset.objects.select_for_update().get(pk=job.asset_id)
    version = ProjectVersion.objects.select_related("project").get(pk=job.project_version_id)
    if asset.project_id != version.project_id or version.archived or version.project.archived:
        job.status = SBOMImport.Status.FAILED
        job.error_code = "scope_changed"
        job.claim = None
        job.lease_until = None
        job.save(update_fields=["status", "error_code", "claim", "lease_until", "updated_at"])
        return False
    original = bytes(job.payload)
    if hashlib.sha256(original).hexdigest() != job.checksum_sha256 or parsed.format != job.format:
        raise SBOMValidationError("SBOM import checksum or format changed.")
    now = timezone.now()
    scan = ScanRun.objects.create(
        asset=asset, project_version=version, scanner_name="sbom-import",
        status=ScanRun.Status.PARTIAL, started_at=now, finished_at=now,
        warnings=["Imported SBOM only; no security scan was performed."],
        metadata={"source": "sbom_import"},
    )
    _persist_parsed_sbom(scan, parsed, original)
    job.scan_run = scan
    job.status = SBOMImport.Status.SUCCEEDED
    job.claim = None
    job.lease_until = None
    job.save(update_fields=["scan_run", "status", "claim", "lease_until", "updated_at"])
    _audit_import(job, CHANGE)
    if asset.project_id is not None:
        record_event(
            event_type=NotificationRoute.EventType.IMPORT_SUCCEEDED,
            dedupe_key=f"sbom-import:{job.pk}",
            project_id=asset.project_id,
            payload={
                "import_id": job.pk,
                "asset_id": asset.pk,
                "project_version_id": version.pk,
                "format": job.format,
            },
        )
    return True


def process_import(import_id: int) -> None:
    claim = claim_import(import_id)
    if claim is None:
        return
    job = SBOMImport.objects.get(pk=import_id)
    try:
        parsed = parse_sbom(job.format, bytes(job.payload))
        if complete_import(import_id, claim, parsed):
            scan_run_id = SBOMImport.objects.values_list("scan_run_id", flat=True).get(
                pk=import_id
            )
            if (
                scan_run_id is not None
                and SecurityPolicy.objects.filter(enabled=True).exists()
            ):
                evaluate_security_policy_scan_task.delay(scan_run_id)
    except SBOMValidationError:
        _fail_import(import_id, claim, "invalid_sbom")


@transaction.atomic
def cancel_import(*, actor_id: int, import_id: int, channel: Channel = "API") -> None:
    _lock_administrator(actor_id)
    job = SBOMImport.objects.select_for_update().get(pk=import_id)
    if job.status == SBOMImport.Status.CANCELLED:
        return
    if job.status not in {SBOMImport.Status.ACCEPTED, SBOMImport.Status.PROCESSING}:
        raise ValidationError({"status": "A completed import cannot be cancelled."})
    job.status = SBOMImport.Status.CANCELLED
    job.claim = None
    job.lease_until = None
    job.save(update_fields=["status", "claim", "lease_until", "updated_at"])
    _audit(actor_id, job, CHANGE, channel)


@transaction.atomic
def download_import(*, actor_id: int, import_id: int, channel: Channel) -> tuple[bytes, str]:
    """Authorize and audit retrieval of a completed import's original bytes."""
    _lock_administrator(actor_id)
    job = SBOMImport.objects.select_related("scan_run").get(pk=import_id)
    if job.status != SBOMImport.Status.SUCCEEDED or job.scan_run is None:
        raise SBOMValidationError("Import has not succeeded.")
    try:
        document = job.scan_run.sbom_documents.get(format=job.format)
    except SBOMDocument.DoesNotExist:
        raise SBOMValidationError("Original SBOM is unavailable.") from None
    content = export_original_sbom(document)
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(job),
        object_id=str(job.pk),
        object_repr=f"SBOM import #{job.pk}",
        action_flag=CHANGE,
        change_message=f"SBOM original download ({channel})",
    )
    return content, document.original_checksum_sha256
