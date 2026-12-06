"""Opt-in scheduling, bounded by the same admission rules as manual scans."""

import hashlib
import json
import logging
from typing import Any

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from ciclosec.assets.ip_targets import ip_schedule_snapshot
from ciclosec.assets.models import Asset, ContainerImage, IPTarget, Repository, WebTarget
from ciclosec.assets.web_targets import web_schedule_snapshot
from ciclosec.common.config import duration_seconds
from ciclosec.common.settings_service import get_effective_config
from ciclosec.scanners.checkov import CHECKOV_SCOPE_WARNING
from ciclosec.scans.api.serializers import ScanRunSerializer
from ciclosec.scans.models import ScanRun, ScanSchedule
from ciclosec.scans.services import (
    ActiveScanError,
    IPScanRateLimitError,
    RepositoryScannerNetworkNotAuthorized,
    ScanAssetInvalid,
    ScanQueueFullError,
    create_scan_for_locked_asset,
    dispatch_scan,
)

logger = logging.getLogger(__name__)


def repository_snapshot(repository: Repository) -> dict[str, Any]:
    return {
        "kind": Asset.Kind.REPOSITORY,
        "id": repository.pk,
        "provider": repository.provider,
        "owner": repository.owner,
        "repository": repository.repository_name,
        "ref": repository.ref,
        "credential_env": repository.credential_env or settings.CICLOSEC_CONFIG.github.token_env,
        "revision": repository.source_revision,
    }


def image_snapshot(image: ContainerImage) -> dict[str, Any]:
    return {
        "kind": Asset.Kind.CONTAINER_IMAGE,
        "id": image.pk,
        "reference": image.image_reference,
        "revision": image.source_revision,
    }


def source_snapshot(asset: Asset) -> dict[str, Any]:
    ScanRunSerializer().validate_asset(asset)
    try:
        if asset.kind == Asset.Kind.REPOSITORY:
            return repository_snapshot(asset.repository)
        if asset.kind == Asset.Kind.CONTAINER_IMAGE:
            return image_snapshot(asset.container_image)
        if asset.kind in (Asset.Kind.DOMAIN, Asset.Kind.WEB_SERVICE):
            web_target = asset.web_target
            web_target.asset = asset
            return web_schedule_snapshot(web_target)
        if asset.kind == Asset.Kind.IP_ADDRESS:
            ip_target = asset.ip_target
            return ip_schedule_snapshot(ip_target)
        raise ValidationError("Scheduled scanning is not supported for this asset type.")
    except (
        Repository.DoesNotExist, ContainerImage.DoesNotExist, WebTarget.DoesNotExist,
        IPTarget.DoesNotExist,
    ) as error:
        raise ValidationError("The scan source is no longer configured.") from error


def source_fingerprint(source: dict[str, Any]) -> str:
    encoded = json.dumps(source, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _checkov_scope_only(scan: ScanRun) -> bool:
    if (
        scan.status != ScanRun.Status.PARTIAL
        or scan.finished_at is None
        or scan.warnings != [CHECKOV_SCOPE_WARNING]
        or not isinstance(scan.metadata, dict)
        or scan.metadata.get("diagnostic_codes") != [ScanRun.Diagnostic.CHECKOV_PARTIAL_SCOPE]
    ):
        return False
    sources = scan.metadata.get("source_results")
    executions = scan.metadata.get("scanner_executions")
    if not isinstance(sources, dict) or not isinstance(executions, dict):
        return False
    if not {"sbom", "osv_scanner", "trivy", "github_dependabot", "checkov"} <= sources.keys():
        return False
    if not {"osv_scanner", "trivy", "checkov"} <= executions.keys():
        return False
    for result in (*sources.values(), *executions.values()):
        if not isinstance(result, dict) or result.get("status") != "available":
            return False
    checkov = sources["checkov"]
    execution = executions["checkov"]
    return (
        checkov.get("scope") == "local_snapshot"
        and execution.get("scope") == "local_snapshot"
        and execution.get("diagnostic") is None
    )


def pause_reason(schedule: ScanSchedule) -> str:
    if schedule.paused_reason:
        return schedule.paused_reason
    last_scan = schedule.last_scan
    if (
        schedule.activated_at is None
        or last_scan is None
        or last_scan.asset_id != schedule.asset_id
    ):
        return "inconsistent"
    problematic = ScanRun.objects.filter(
        asset_id=schedule.asset_id,
        created_at__gte=schedule.activated_at,
        status__in=[ScanRun.Status.FAILED, ScanRun.Status.PARTIAL],
    )
    if any(not _checkov_scope_only(scan) for scan in problematic.iterator()):
        return "scan_failed_or_partial"
    if last_scan.status == ScanRun.Status.CANCELLED:
        return "scan_cancelled"
    if last_scan.status not in ScanRun.Status.values:
        return "inconsistent"
    if last_scan.status in (ScanRun.Status.SUCCEEDED, ScanRun.Status.PARTIAL) and (
        last_scan.finished_at is None
    ):
        return "inconsistent"
    return ""


def describe_schedule(asset: Asset) -> dict[str, Any]:
    schedule = ScanSchedule.objects.filter(asset=asset).first()
    try:
        source = source_snapshot(asset)
    except ValidationError:
        source = None
    result: dict[str, Any] = {
        "source": source,
        "source_fingerprint": source_fingerprint(source) if source is not None else None,
    }
    if schedule is None or not schedule.enabled:
        return {**result, "status": "disabled", "last_scan_id": None}
    reason = pause_reason(schedule)
    if not reason:
        if source is None:
            reason = "invalid_source"
        elif source != schedule.source_snapshot:
            reason = "source_changed"
    return {
        **result,
        "status": "paused" if reason else "enabled",
        "reason": reason or None,
        "last_scan_id": schedule.last_scan_id,
    }


def dispatch_scheduled_scan(scan: ScanRun) -> bool:
    from ciclosec.scanners.tasks import (
        scan_container_image_task,
        scan_ip_target_task,
        scan_repository_task,
        scan_web_target_task,
    )

    sends: dict[str, Any] = {
        Asset.Kind.REPOSITORY: scan_repository_task.delay,
        Asset.Kind.CONTAINER_IMAGE: scan_container_image_task.delay,
        Asset.Kind.DOMAIN: scan_web_target_task.delay,
        Asset.Kind.WEB_SERVICE: scan_web_target_task.delay,
        Asset.Kind.IP_ADDRESS: scan_ip_target_task.delay,
    }
    return dispatch_scan(scan.pk, sends[scan.asset.kind])


def schedule_interval_key(kind: str) -> str:
    keys: dict[str, str] = {
        Asset.Kind.REPOSITORY: "repositories",
        Asset.Kind.CONTAINER_IMAGE: "container_images",
        Asset.Kind.DOMAIN: "web_targets",
        Asset.Kind.WEB_SERVICE: "web_targets",
        Asset.Kind.IP_ADDRESS: "ip_targets",
    }
    return keys[kind]


def process_schedule(asset_id: int) -> None:
    """Reconcile a single schedule; multiple pollers serialize on its asset."""
    with transaction.atomic():
        asset = Asset.objects.select_for_update().get(pk=asset_id)
        schedule = ScanSchedule.objects.select_for_update().get(asset=asset)
        if not schedule.enabled or schedule.paused_reason:
            return
        if ScanRun.objects.filter(
            asset=asset, status__in=[ScanRun.Status.QUEUED, ScanRun.Status.RUNNING]
        ).exists():
            return
        reason = pause_reason(schedule)
        if not reason:
            try:
                current_source = source_snapshot(asset)
            except ValidationError:
                reason = "invalid_source"
            else:
                if current_source != schedule.source_snapshot:
                    reason = "source_changed"
        if reason:
            schedule.paused_reason = reason
            schedule.save(update_fields=["paused_reason"])
            logger.warning("Scheduled scans for asset %s paused: %s", asset.pk, reason)
            return
        latest = (
            ScanRun.objects.filter(
                Q(status=ScanRun.Status.SUCCEEDED)
                | Q(status=ScanRun.Status.PARTIAL, created_at__gte=schedule.activated_at),
                asset=asset,
                finished_at__gte=schedule.activated_at,
            )
            .order_by("-finished_at", "-pk")
            .first()
        )
        if latest is None or latest.finished_at is None:
            schedule.paused_reason = "inconsistent"
            schedule.save(update_fields=["paused_reason"])
            logger.error("Scheduled scans for asset %s have inconsistent history", asset.pk)
            return
        key = schedule_interval_key(asset.kind)
        interval = duration_seconds(get_effective_config().scanning.schedules.get(key, "24h"))
        if (timezone.now() - latest.finished_at).total_seconds() < interval:
            return
        try:
            scan = create_scan_for_locked_asset(asset)
        except (ActiveScanError, ScanQueueFullError, IPScanRateLimitError):
            return
        except ScanAssetInvalid:
            schedule.paused_reason = "invalid_source"
            schedule.save(update_fields=["paused_reason"])
            logger.warning("Scheduled scans for asset %s paused: invalid source", asset.pk)
            return
        except RepositoryScannerNetworkNotAuthorized:
            schedule.paused_reason = "repository_network_disabled"
            schedule.save(update_fields=["paused_reason"])
            logger.warning(
                "Scheduled scans for asset %s paused: repository network disabled", asset.pk
            )
            return
        scan.metadata = {**scan.metadata, "scheduled_source": schedule.source_snapshot}
        scan.save(update_fields=["metadata"])
        schedule.last_scan = scan
        schedule.save(update_fields=["last_scan"])
        transaction.on_commit(lambda: dispatch_scheduled_scan(scan))


def process_schedules() -> None:
    for asset_id in (
        ScanSchedule.objects.filter(enabled=True, paused_reason="")
        .order_by("asset_id")
        .values_list("asset_id", flat=True)
        .iterator()
    ):
        process_schedule(asset_id)
