"""Read-only scan history queries."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import timedelta
from typing import Any, Literal, TypedDict

import redis.exceptions
from django.conf import settings
from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.db import connection, transaction
from django.db.models import CharField, Count, F, Func, Q, Value
from django.db.models.lookups import Exact
from django.db.transaction import TransactionManagementError
from django.utils import timezone
from kombu.exceptions import OperationalError

from ciclosec.assets.access import visible_scans
from ciclosec.assets.ip_targets import ip_scan_snapshot, validate_ip_scope
from ciclosec.assets.models import Asset, ContainerImage, IPScanRateLimit, IPTarget, WebTarget
from ciclosec.assets.web_targets import web_scan_snapshot
from ciclosec.common.config import GitHubCredentialNotAuthorized
from ciclosec.common.permissions import lock_project_operator
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission
from ciclosec.scanners.process import ScannerExecutionError
from ciclosec.scans.models import ScanConcurrencyGate, ScanRun

logger = logging.getLogger(__name__)

SCAN_AUDIT_MESSAGES = {
    ADDITION: {
        "API": "Requested scan via API",
        "dashboard": "Requested scan via dashboard",
        "MCP": "Requested scan via MCP",
        "workflow": "Requested scan via workflow",
    },
    CHANGE: {
        "API": "Cancelled queued scan via API",
        "dashboard": "Cancelled queued scan via dashboard",
        "MCP": "Cancelled queued scan via MCP",
        "workflow": "Cancelled queued scan via workflow",
    },
}
SCHEDULE_AUDIT_MESSAGES = {
    "enable": {
        "API": "Enabled scan schedule via API",
        "dashboard": "Enabled scan schedule via dashboard",
        "MCP": "Enabled scan schedule via MCP",
    },
    "disable": {
        "API": "Disabled scan schedule via API",
        "dashboard": "Disabled scan schedule via dashboard",
        "MCP": "Disabled scan schedule via MCP",
    },
}
_SCAN_AUDIT_ACTIONS = {
    "request": ADDITION, "cancel": CHANGE, "cancel_ip": CHANGE, "cancel_web": CHANGE,
}


def _record_scan_audit(
    *, obj: Asset | ScanRun, actor_id: int | None, action: int, message: str
) -> None:
    if not connection.in_atomic_block:
        raise TransactionManagementError("Scan action audit requires a transaction")
    if actor_id is None or obj.pk is None:
        raise ValueError("Audit requires a saved actor and resource.")
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(obj),
        object_id=str(obj.pk),
        object_repr=f"{obj._meta.label} #{obj.pk}",
        action_flag=action,
        change_message=message,
    )


def record_scan_action(
    *,
    scan: ScanRun,
    actor_id: int | None,
    operation: Literal["request", "cancel", "cancel_ip", "cancel_web"],
    channel: Literal["API", "dashboard", "MCP", "workflow"],
) -> None:
    """Record a scan action in the caller's transaction without scan details."""
    action = _SCAN_AUDIT_ACTIONS[operation]
    _record_scan_audit(
        obj=scan, actor_id=actor_id, action=action,
        message=(
            f"Requested {operation.removeprefix('cancel_').upper()} scan cancellation via {channel}"
            if operation in ("cancel_ip", "cancel_web") else SCAN_AUDIT_MESSAGES[action][channel]
        ),
    )


def record_schedule_change(
    *,
    asset: Asset,
    actor_id: int | None,
    operation: Literal["enable", "disable"],
    channel: Literal["API", "dashboard", "MCP"],
) -> None:
    """Record a schedule change without persisting its source snapshot."""
    _record_scan_audit(
        obj=asset,
        actor_id=actor_id,
        action=CHANGE,
        message=SCHEDULE_AUDIT_MESSAGES[operation][channel],
    )


class ActiveScanError(Exception):
    def __init__(self, scan_id: int) -> None:
        self.scan_id = scan_id
        super().__init__("An active scan already exists for this asset.")


class ScanCancellationConflict(ValueError):
    """The selected scan cannot be cancelled by this operation."""


def cancel_scan(
    *,
    scan_id: int,
    actor: Any,
    operation: Literal["cancel", "cancel_ip", "cancel_web"],
    channel: Literal["API", "dashboard", "MCP"],
    confirm: bool,
) -> tuple[ScanRun, int]:
    """Request cancellation, rechecking the operator and MCP grant under lock."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    with transaction.atomic():
        if channel == "MCP":
            lock_mcp_permission("allow_scan_cancellation")
            if not get_effective_config().mcp.enabled:
                raise PermissionDenied("MCP is disabled.")
        asset_id = ScanRun.objects.values_list("asset_id", flat=True).get(pk=scan_id)
        # Active probes hold the asset lock; the shared authorization lock still guards grants.
        lock_project_operator(actor, asset_id, lock_asset=operation == "cancel")
        if channel == "MCP" and not get_user_model().objects.filter(
            pk=actor.pk, is_active=True, is_staff=True
        ).exists():
            raise PermissionDenied("MCP operator authorization was revoked.")
        scan = ScanRun.objects.select_for_update().get(pk=scan_id, asset_id=asset_id)
        if operation == "cancel":
            if scan.status != ScanRun.Status.QUEUED or scan.started_at is not None:
                raise ScanCancellationConflict("Only scans that have not started can be cancelled.")
        else:
            scanner = "tcp-inventory" if operation == "cancel_ip" else "web-posture"
            if scan.scanner_name != scanner or scan.status not in (
                ScanRun.Status.QUEUED, ScanRun.Status.RUNNING,
            ):
                raise ScanCancellationConflict("No active scan of this type to cancel.")
        if not isinstance(scan.metadata, dict):
            raise ValueError(f"Scan {scan.pk} has invalid metadata")
        if operation != "cancel" and scan.metadata.get("cancel_requested_by_user_id") is not None:
            return scan, 202
        if operation == "cancel":
            scan.metadata = {**scan.metadata, "cancelled_by_user_id": actor.pk}
        else:
            scan.metadata = {**scan.metadata, "cancel_requested_by_user_id": actor.pk}
        if scan.status == ScanRun.Status.QUEUED:
            scan.status = ScanRun.Status.CANCELLED
            scan.finished_at = timezone.now()
        scan.save(update_fields=["status", "finished_at", "metadata"])
        record_scan_action(scan=scan, actor_id=actor.pk, operation=operation, channel=channel)
        return scan, 202 if scan.status == ScanRun.Status.RUNNING else 200


class ScanQueueFullError(Exception):
    pass


class ScanAssetInvalid(ValueError):
    """The registered asset is not eligible for a manual scan."""


class IPScanRateLimitError(ScanAssetInvalid):
    """The registered address is temporarily subject to its scan frequency limit."""


class RepositoryScannerNetworkNotAuthorized(Exception):
    def __init__(self) -> None:
        super().__init__("Repository scanners with possible network access are not authorized.")


def scan_cancellation_requested(scan_id: int) -> bool:
    metadata = ScanRun.objects.values_list("metadata", flat=True).get(pk=scan_id)
    if not isinstance(metadata, dict):
        raise ScannerExecutionError("Scan metadata is invalid")
    return metadata.get("cancel_requested_by_user_id") is not None


_DIAGNOSTIC_MESSAGES: dict[str, str] = {
    ScanRun.Diagnostic.ASSET_DISABLED: "The asset was disabled and the scan did not start.",
    ScanRun.Diagnostic.ASSET_KIND_MISMATCH: (
        "The asset type does not match the requested scan."
    ),
    ScanRun.Diagnostic.REPOSITORY_MISSING: "The repository source is not configured.",
    ScanRun.Diagnostic.REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED: (
        "Repository scanners that can use the network are not authorized "
        "in the worker configuration."
    ),
    ScanRun.Diagnostic.CREDENTIAL_MISSING: (
        "The GitHub credential is missing from the worker environment."
    ),
    ScanRun.Diagnostic.CREDENTIAL_NOT_AUTHORIZED: (
        "The GitHub credential variable is not authorized in the worker."
    ),
    ScanRun.Diagnostic.TEMPORARY_DIRECTORY_UNAVAILABLE: (
        "The temporary directory could not be created. Check worker disk space and permissions."
    ),
    ScanRun.Diagnostic.REPOSITORY_CHECKOUT_FAILED: (
        "The repository could not be accessed. Check the reference, permissions and connection."
    ),
    ScanRun.Diagnostic.REPOSITORY_SBOM_FAILED: "The repository SBOM could not be generated.",
    ScanRun.Diagnostic.SBOM_INVALID: "The generated SBOM did not pass validation.",
    ScanRun.Diagnostic.SBOM_EMPTY_WITH_DEPENDENCY_FINDINGS: (
        "The SBOM contains no components, but there are dependency findings. "
        "Check the resolved versions before interpreting the result."
    ),
    ScanRun.Diagnostic.OSV_UNAVAILABLE: "OSV-Scanner results could not be obtained.",
    ScanRun.Diagnostic.TRIVY_UNAVAILABLE: "Trivy findings could not be obtained.",
    ScanRun.Diagnostic.RUFF_UNAVAILABLE: "Ruff results could not be obtained.",
    ScanRun.Diagnostic.RUFF_VERSION_UNAVAILABLE: "The Ruff version could not be obtained.",
    ScanRun.Diagnostic.SEMGREP_UNAVAILABLE: "Semgrep results could not be obtained.",
    ScanRun.Diagnostic.SEMGREP_VERSION_UNAVAILABLE: "The Semgrep version could not be obtained.",
    ScanRun.Diagnostic.GITLEAKS_UNAVAILABLE: "Gitleaks results could not be obtained.",
    ScanRun.Diagnostic.GITLEAKS_VERSION_UNAVAILABLE: "The Gitleaks version could not be obtained.",
    ScanRun.Diagnostic.HADOLINT_UNAVAILABLE: "Hadolint results could not be obtained.",
    ScanRun.Diagnostic.HADOLINT_VERSION_UNAVAILABLE: "The Hadolint version could not be obtained.",
    ScanRun.Diagnostic.CHECKOV_UNAVAILABLE: (
        "Complete Checkov results could not be obtained."
    ),
    ScanRun.Diagnostic.CHECKOV_PARTIAL_SCOPE: (
        "Checkov analyzes only the local copy; coverage of external modules is not guaranteed."
    ),
    ScanRun.Diagnostic.OSV_VERSION_UNAVAILABLE: "The OSV-Scanner version could not be checked.",
    ScanRun.Diagnostic.TRIVY_VERSION_UNAVAILABLE: "The Trivy version could not be checked.",
    ScanRun.Diagnostic.DEPENDABOT_UNAVAILABLE: (
        "Dependabot alerts could not be retrieved. Check permissions and configuration."
    ),
    ScanRun.Diagnostic.SCANNER_DATABASE_FRESHNESS_UNVERIFIED: (
        "Local scanner databases were used; CicloSec could not verify their freshness."
    ),
    ScanRun.Diagnostic.SCANNER_DATABASE_CACHE_UNAVAILABLE: (
        "A configured local database is missing; the scanner could not use full local coverage."
    ),
    ScanRun.Diagnostic.REPOSITORY_SOURCE_CHANGED: (
        "The repository source changed during the scan; results are historical."
    ),
    ScanRun.Diagnostic.IMAGE_SCANNING_DISABLED: (
        "Local image scanning is not enabled in the worker configuration."
    ),
    ScanRun.Diagnostic.IMAGE_SOURCE_MISSING: "The image reference is not configured.",
    ScanRun.Diagnostic.IMAGE_NOT_ALLOWLISTED: "The image is not allowlisted.",
    ScanRun.Diagnostic.IMAGE_SBOM_FAILED: (
        "The image SBOM could not be generated. Check the local image and daemon access."
    ),
    ScanRun.Diagnostic.IMAGE_FINDINGS_UNAVAILABLE: (
        "Trivy findings could not be obtained for the image."
    ),
    ScanRun.Diagnostic.IMAGE_SOURCE_CHANGED: (
        "The image source changed during the scan; the previous digest was not assigned to it."
    ),
    ScanRun.Diagnostic.WEB_AUTHORIZATION_INVALID: (
        "The verification, scope or authorized document changed or expired."
    ),
    ScanRun.Diagnostic.WEB_PROBE_UNAVAILABLE: (
        "One or more web checks could not be completed."
    ),
    ScanRun.Diagnostic.SPECTRAL_UNAVAILABLE: (
        "Isolated analysis of the OpenAPI document could not be completed."
    ),
    ScanRun.Diagnostic.IP_AUTHORIZATION_INVALID: (
        "The IP authorization expired or the scope changed."
    ),
    ScanRun.Diagnostic.IP_SCAN_UNAVAILABLE: (
        "TCP port inventory could not be completed."
    ),
    ScanRun.Diagnostic.CORRELATION_UNAVAILABLE: (
        "Not all findings could be correlated with the available intelligence."
    ),
    ScanRun.Diagnostic.MANUALLY_RECOVERED: (
        "An operator marked the scan as interrupted during maintenance; "
        "the cause has not been verified."
    ),
    ScanRun.Diagnostic.SCHEDULED_SOURCE_CHANGED: (
        "The source changed since scheduling was authorized; its scan did not start."
    ),
}
_UNKNOWN_DIAGNOSTIC = (
    "No detailed explanation is available. Review local logs carefully."
)


def lock_scan_capacity_gate() -> None:
    """Serialize scan admission decisions within the caller's transaction."""
    if not connection.in_atomic_block:
        raise TransactionManagementError("Scan capacity requires a transaction")
    ScanConcurrencyGate.objects.get_or_create(pk=1)
    ScanConcurrencyGate.objects.select_for_update().get(pk=1)


def validate_scan_asset(
    asset: Asset, *, repository_credential_override: bool = False
) -> Asset:
    """Validate the registered source used by manual scan requests."""
    if not asset.enabled:
        raise ScanAssetInvalid("Only enabled assets can be scanned.")
    if asset.kind == Asset.Kind.REPOSITORY:
        if not hasattr(asset, "repository"):
            raise ScanAssetInvalid("Repository source configuration is required before scanning.")
        if not repository_credential_override:
            try:
                settings.CICLOSEC_CONFIG.github.credential_name(asset.repository.credential_env)
            except GitHubCredentialNotAuthorized:
                raise ScanAssetInvalid(
                    "The repository credential variable is not authorized by local configuration."
                ) from None
        return asset
    if asset.kind == Asset.Kind.CONTAINER_IMAGE:
        try:
            container_image = asset.container_image
        except ContainerImage.DoesNotExist:
            raise ScanAssetInvalid(
                "Container image source configuration is required before scanning."
            ) from None
        docker_config = get_effective_config().docker
        if not docker_config.enabled or not docker_config.allow_local_daemon:
            raise ScanAssetInvalid("Local Docker image scanning is disabled by configuration.")
        if container_image.image_reference not in {
            image.reference for image in docker_config.images
        }:
            raise ScanAssetInvalid("Container image reference is not allowlisted.")
        return asset
    if asset.kind in (Asset.Kind.DOMAIN, Asset.Kind.WEB_SERVICE):
        target = WebTarget.objects.filter(asset=asset).first()
        if target is None or not target.is_verified:
            raise ScanAssetInvalid("A current ownership verification is required before scanning.")
        return asset
    if asset.kind == Asset.Kind.IP_ADDRESS:
        ip_target = IPTarget.objects.filter(asset=asset).first()
        if ip_target is None or not ip_target.is_authorized:
            raise ScanAssetInvalid("A current IP authorization is required before scanning.")
        try:
            validate_ip_scope(
                address=ip_target.address, ports=ip_target.ports, max_ports=ip_target.max_ports,
                timeout_seconds=ip_target.timeout_seconds,
                interval_seconds=ip_target.interval_seconds,
                port_delay_seconds=ip_target.port_delay_seconds,
            )
        except ValueError:
            raise ScanAssetInvalid("The registered IP scope is invalid.") from None
        return asset
    raise ScanAssetInvalid("This asset type cannot be scanned.")


def create_scan_for_locked_asset(asset: Asset) -> ScanRun:
    """Admit one scan while the caller holds the asset lock in a transaction."""
    if not connection.in_atomic_block:
        raise TransactionManagementError("Scan admission requires a transaction")
    if asset.kind not in (
        Asset.Kind.REPOSITORY, Asset.Kind.CONTAINER_IMAGE, Asset.Kind.DOMAIN,
        Asset.Kind.WEB_SERVICE, Asset.Kind.IP_ADDRESS,
    ):
        raise ScanAssetInvalid("This asset type cannot be scanned.")
    active = (
        ScanRun.objects.filter(
            asset=asset, status__in=[ScanRun.Status.QUEUED, ScanRun.Status.RUNNING]
        )
        .order_by("created_at", "id")
        .first()
    )
    if active is not None:
        raise ActiveScanError(active.pk)
    execution = get_effective_config().scanning.execution
    if asset.kind == Asset.Kind.REPOSITORY and not execution.allow_repository_scanners_with_network:
        raise RepositoryScannerNetworkNotAuthorized()
    lock_scan_capacity_gate()
    if ScanRun.objects.filter(status=ScanRun.Status.QUEUED).count() >= execution.max_queued_scans:
        raise ScanQueueFullError("The scan queue is full.")
    metadata: dict[str, Any] = {"initial_dispatch_pending": True}
    if asset.kind in (Asset.Kind.DOMAIN, Asset.Kind.WEB_SERVICE):
        target = WebTarget.objects.select_for_update().get(asset=asset)
        if not target.is_verified:
            raise ScanAssetInvalid("A current ownership verification is required before scanning.")
        target.asset = asset
        metadata["web_source"] = web_scan_snapshot(target)
    if asset.kind == Asset.Kind.IP_ADDRESS:
        ip_target = IPTarget.objects.select_for_update().get(asset=asset)
        if not ip_target.is_authorized:
            raise ScanAssetInvalid("A current IP authorization is required before scanning.")
        now = timezone.now()
        IPScanRateLimit.objects.get_or_create(
            address=ip_target.address, defaults={"next_allowed_at": now}
        )
        rate = IPScanRateLimit.objects.select_for_update().get(address=ip_target.address)
        if rate.next_allowed_at > now or ScanRun.objects.filter(
            status__in=[ScanRun.Status.QUEUED, ScanRun.Status.RUNNING],
            metadata__ip_source__address=ip_target.address,
        ).exists():
            raise IPScanRateLimitError("The IP scan frequency limit is active.")
        rate.next_allowed_at = now + timedelta(seconds=ip_target.interval_seconds)
        rate.save(update_fields=["next_allowed_at"])
        metadata["ip_source"] = ip_scan_snapshot(ip_target)
    scanner_names: dict[str, str] = {
        Asset.Kind.REPOSITORY: "repository-security",
        Asset.Kind.CONTAINER_IMAGE: "container-image-security",
        Asset.Kind.DOMAIN: "web-posture",
        Asset.Kind.WEB_SERVICE: "web-posture",
        Asset.Kind.IP_ADDRESS: "tcp-inventory",
    }
    return ScanRun.objects.create(
        asset=asset,
        scanner_name=scanner_names[asset.kind],
        metadata=metadata,
    )


def reserve_manual_scan_for_locked_asset(
    asset: Asset,
    *,
    actor_id: int | None,
    channel: Literal["API", "dashboard", "MCP", "workflow"],
    repository_credential_override: bool = False,
) -> ScanRun:
    """Validate, admit and audit a manual scan in the caller's transaction."""
    validate_scan_asset(asset, repository_credential_override=repository_credential_override)
    scan = create_scan_for_locked_asset(asset)
    record_scan_action(scan=scan, actor_id=actor_id, operation="request", channel=channel)
    return scan


class McpScanRequestResult(TypedDict):
    asset_id: int
    scan_id: int | None
    status: str | None
    outcome: Literal[
        "accepted", "dispatch_pending", "delivery_uncertain", "duplicate", "queue_full"
    ]


def request_mcp_scan(*, asset_id: int, actor: Any) -> McpScanRequestResult:
    """Reserve and publish a scan using the same admission rules as UI and API."""
    if type(asset_id) is not int or asset_id <= 0:
        raise ScanAssetInvalid("A registered asset ID is required.")
    if not actor.is_authenticated or actor.pk is None:
        raise PermissionDenied("An active staff account is required.")
    delivery: Literal["accepted", "dispatch_pending", "delivery_uncertain"] = "dispatch_pending"
    with transaction.atomic():
        lock_mcp_permission("allow_run_scan")
        config = get_effective_config()
        if not config.mcp.enabled or not config.scanning.execution.allow_on_demand:
            raise PermissionDenied("On-demand scans are disabled.")
        authorized = (
            get_user_model()
            .objects.select_for_update()
            .filter(pk=actor.pk, is_active=True, is_staff=True)
            .exists()
        )
        if not authorized:
            raise PermissionDenied("An active staff account is required.")
        asset = Asset.objects.select_for_update().filter(pk=asset_id).first()
        if asset is None:
            raise ScanAssetInvalid("The registered asset does not exist.")
        try:
            scan = reserve_manual_scan_for_locked_asset(asset, actor_id=actor.pk, channel="MCP")
        except ActiveScanError as error:
            active = ScanRun.objects.get(pk=error.scan_id)
            return {
                "asset_id": asset_id,
                "scan_id": active.pk,
                "status": active.status,
                "outcome": "duplicate",
            }
        except ScanQueueFullError:
            return {"asset_id": asset_id, "scan_id": None, "status": None, "outcome": "queue_full"}

        def dispatch() -> None:
            nonlocal delivery
            from ciclosec.scanners.tasks import (
                scan_container_image_task,
                scan_ip_target_task,
                scan_repository_task,
                scan_web_target_task,
            )

            senders: dict[str, Callable[[int], Any]] = {
                Asset.Kind.CONTAINER_IMAGE: scan_container_image_task.delay,
                Asset.Kind.REPOSITORY: scan_repository_task.delay,
                Asset.Kind.DOMAIN: scan_web_target_task.delay,
                Asset.Kind.WEB_SERVICE: scan_web_target_task.delay,
                Asset.Kind.IP_ADDRESS: scan_ip_target_task.delay,
            }
            send = senders[asset.kind]
            delivery = "accepted" if dispatch_scan(scan.pk, send) else "delivery_uncertain"

        transaction.on_commit(dispatch)
    scan.refresh_from_db()
    return {
        "asset_id": asset_id,
        "scan_id": scan.pk,
        "status": scan.status,
        "outcome": delivery,
    }


def dispatch_scan(scan_id: int, send: Callable[[int], Any]) -> bool:
    """Dispatch after commit and record a delivery that could not be confirmed."""
    try:
        send(scan_id)
    except (OperationalError, redis.exceptions.RedisError, OSError):
        logger.error("Scan %s: task delivery could not be confirmed", scan_id)
        record_uncertain_dispatch(scan_id)
        return False
    with transaction.atomic():
        scan = ScanRun.objects.select_for_update().get(pk=scan_id)
        if not isinstance(scan.metadata, dict):
            raise ValueError(f"Scan {scan_id} has invalid metadata")
        if scan.metadata.get("initial_dispatch_pending") is True:
            scan.metadata = {**scan.metadata}
            del scan.metadata["initial_dispatch_pending"]
            scan.save(update_fields=["metadata"])
    return True


def record_uncertain_dispatch(scan_run_id: int) -> None:
    """Record uncertain delivery without changing a claimed scan."""
    with transaction.atomic():
        scan = ScanRun.objects.select_for_update().get(pk=scan_run_id)
        if scan.status != ScanRun.Status.QUEUED:
            return
        if not isinstance(scan.metadata, dict):
            raise ValueError(f"Scan {scan_run_id} has invalid metadata")
        scan.metadata = {**scan.metadata, "dispatch_uncertain": True}
        scan.save(update_fields=["metadata"])


def uncertain_dispatch_condition() -> Q:
    """Match queued scans with an unconfirmed initial or subsequent delivery."""
    if connection.vendor == "sqlite":

        def is_true(key: str) -> Q:
            json_type = Func(
                F("metadata"),
                Value(f"$.{key}"),
                function="JSON_TYPE",
                output_field=CharField(),
            )
            return Q(Exact(json_type, Value("true")))

        markers = is_true("dispatch_uncertain") | is_true("initial_dispatch_pending")
    else:
        markers = Q(metadata__dispatch_uncertain=True) | Q(metadata__initial_dispatch_pending=True)
    return Q(status=ScanRun.Status.QUEUED) & markers


def get_scan_queue_status(*, actor_id: int | None = None) -> dict[str, int | bool]:
    """Return global recorded scan capacity, not broker or worker health."""
    scans = visible_scans(actor_id)
    counts = scans.aggregate(
        queued_count=Count("pk", filter=Q(status=ScanRun.Status.QUEUED)),
        running_count=Count("pk", filter=Q(status=ScanRun.Status.RUNNING)),
        delivery_uncertain_count=Count("pk", filter=uncertain_dispatch_condition()),
    )
    execution = get_effective_config().scanning.execution
    return {
        "queued_count": counts["queued_count"],
        "queued_limit": execution.max_queued_scans,
        "running_count": counts["running_count"],
        "running_limit": execution.max_concurrent_scans,
        "delivery_uncertain_count": counts["delivery_uncertain_count"],
        "queue_full": counts["queued_count"] >= execution.max_queued_scans,
    }


def scan_diagnostic_messages(scan: ScanRun) -> list[str]:
    """Return fixed, safe descriptions without exposing stored raw errors."""
    if scan.status not in {ScanRun.Status.FAILED, ScanRun.Status.PARTIAL}:
        return []
    codes = scan.metadata.get("diagnostic_codes") if isinstance(scan.metadata, dict) else None
    if not isinstance(codes, list) or not codes:
        return [_UNKNOWN_DIAGNOSTIC]
    messages = []
    for code in codes:
        message = _DIAGNOSTIC_MESSAGES.get(code) if isinstance(code, str) else None
        message = message or _UNKNOWN_DIAGNOSTIC
        if message not in messages:
            messages.append(message)
    if ScanRun.Diagnostic.REPOSITORY_CHECKOUT_FAILED in codes and isinstance(scan.metadata, dict):
        detail = scan.metadata.get("repository_checkout_failure")
        if isinstance(detail, dict):
            stages = {
                "commit_lookup": "GitHub checkout stage: commit lookup.",
                "archive_request": "GitHub checkout stage: archive request.",
                "archive_download": "GitHub checkout stage: archive download.",
                "archive_extraction": "GitHub checkout stage: archive extraction.",
            }
            stage = detail.get("stage")
            stage_message = stages.get(stage) if isinstance(stage, str) else None
            if stage_message:
                messages.append(stage_message)
                status = detail.get("http_status")
                if type(status) is int and 100 <= status <= 599:
                    messages.append(f"HTTP {status}")
    return messages


def scan_source_executions(scan: ScanRun) -> list[dict[str, Any]]:
    """Return bounded scanner coverage without arbitrary metadata or error text."""
    if not isinstance(scan.metadata, dict):
        raise ValueError("Invalid scan metadata")
    sources = scan.metadata.get("source_results", {})
    executions = scan.metadata.get("scanner_executions", {})
    if not isinstance(sources, dict) or not isinstance(executions, dict):
        raise ValueError("Invalid scanner coverage metadata")
    names = (
        "sbom", "osv_scanner", "trivy", "github_dependabot", "ruff", "semgrep",
        "gitleaks", "hadolint", "checkov", "web_posture", "spectral",
    )
    results = []
    for name in names:
        if name not in sources and name not in executions:
            continue
        source = sources.get(name, {})
        execution = executions.get(name, {})
        if not isinstance(source, dict) or not isinstance(execution, dict):
            raise ValueError("Invalid scanner coverage entry")
        status = execution.get("status", source.get("status"))
        count = execution.get("finding_count", source.get("finding_count"))
        duration = execution.get("duration_ms")
        version = execution.get("version")
        diagnostic = execution.get("diagnostic")
        match = re.fullmatch(
            r"(?:(?:trivy|version:|osv-scanner|ruff|semgrep|gitleaks|hadolint|checkov|"
            r"spectral)\s+)?v?(\d{1,6}(?:\.\d{1,6}){0,3})",
            version, re.IGNORECASE,
        ) if isinstance(version, str) else None
        results.append({
            "source": name,
            "status": status if status in ("available", "partial", "unavailable", "skipped")
            else "unknown",
            "finding_count": count if type(count) is int and 0 <= count <= 2_147_483_647 else None,
            "duration_ms": (
                duration if type(duration) is int and 0 <= duration <= 2_147_483_647 else None
            ),
            "version": match.group(1) if match else None,
            "diagnostic": diagnostic if diagnostic in ScanRun.Diagnostic.values else None,
            "scope": "local_snapshot" if (
                execution.get("scope", source.get("scope")) == "local_snapshot"
            ) else None,
        })
    if set(sources).union(executions) - set(names):
        results.append({
            "source": "unknown", "status": "unknown", "finding_count": None,
            "duration_ms": None, "version": None, "diagnostic": None, "scope": None,
        })
    return results


def list_scan_history(
    *,
    asset_id: int | None,
    limit: int,
    offset: int,
    scan_id: int | None = None,
    status: str | None = None,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Return bounded scan history without scanner output or metadata."""
    scans = visible_scans(
        actor_id, queryset=ScanRun.objects.select_related("asset")
    ).order_by("-created_at", "-id")
    if asset_id is not None:
        scans = scans.filter(asset_id=asset_id)
    if scan_id is not None:
        scans = scans.filter(pk=scan_id)
    if status is not None:
        if status not in ScanRun.Status.values:
            raise ValueError("Unsupported scan status")
        scans = scans.filter(status=status)
    total = scans.count()
    items = []
    for scan in scans[offset : offset + limit]:
        warnings = scan.warnings
        if not isinstance(warnings, list):
            raise ValueError(f"Scan {scan.pk} has invalid warning metadata")
        if not isinstance(scan.metadata, dict):
            raise ValueError(f"Scan {scan.pk} has invalid execution metadata")
        items.append(
            {
                "id": scan.pk,
                "asset_id": scan.asset_id,
                "asset_name": scan.asset.name,
                "scanner_name": scan.scanner_name,
                "scanner_version": scan.scanner_version,
                "status": scan.status,
                "started_at": scan.started_at,
                "finished_at": scan.finished_at,
                "created_at": scan.created_at,
                "duration_seconds": scan.duration_seconds,
                "warning_count": len(warnings),
                "has_error": bool(scan.error_summary),
                "diagnostic_messages": scan_diagnostic_messages(scan),
                "dispatch_uncertain": scan.status == ScanRun.Status.QUEUED and (
                    scan.metadata.get("dispatch_uncertain") is True
                    or scan.metadata.get("initial_dispatch_pending") is True
                ),
                "cancellation_pending": scan.status in (
                    ScanRun.Status.QUEUED, ScanRun.Status.RUNNING,
                ) and scan.metadata.get("cancel_requested_by_user_id") is not None,
            }
        )
    return {"total": total, "limit": limit, "offset": offset, "items": items}
