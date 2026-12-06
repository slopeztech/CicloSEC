"""Cooperative, explicitly authorized inventory of a single IP address."""

from __future__ import annotations

import math
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

from django.db import transaction
from django.utils import timezone

from ciclosec.assets.ip_targets import ip_scan_snapshot, ip_schedule_snapshot, validate_ip_scope
from ciclosec.assets.models import Asset, IPScanRateLimit, IPTarget
from ciclosec.scanners.ip_ports import scan_tcp_port
from ciclosec.scanners.process import ScannerCancelled, ScannerExecutionError
from ciclosec.scanners.services import _add_diagnostic, _start_scan
from ciclosec.scans.models import PortObservation, ScanRun
from ciclosec.scans.services import scan_cancellation_requested


class IPAuthorizationError(Exception):
    """The registered address or its authorization changed."""


@contextmanager
def _authorized_target(asset_id: int, snapshot: object) -> Iterator[IPTarget]:
    with transaction.atomic():
        asset = Asset.objects.select_for_update().filter(pk=asset_id).first()
        target = IPTarget.objects.select_for_update().filter(asset_id=asset_id).first()
        if (
            asset is None or target is None or not asset.enabled
            or asset.kind != Asset.Kind.IP_ADDRESS or not target.is_authorized
            or not isinstance(snapshot, dict) or ip_scan_snapshot(target) != snapshot
        ):
            raise IPAuthorizationError
        try:
            validate_ip_scope(
                address=target.address, ports=target.ports, max_ports=target.max_ports,
                timeout_seconds=target.timeout_seconds, interval_seconds=target.interval_seconds,
                port_delay_seconds=target.port_delay_seconds,
            )
        except ValueError:
            raise IPAuthorizationError from None
        yield target


def _finish(
    scan_id: int, *, status: str, message: str = "", code: ScanRun.Diagnostic | None = None,
    allow_cancel: bool = True,
) -> ScanRun:
    with transaction.atomic():
        scan = ScanRun.objects.select_for_update().get(pk=scan_id)
        if scan.status != ScanRun.Status.RUNNING:
            return scan
        if allow_cancel and scan_cancellation_requested(scan_id):
            status = ScanRun.Status.CANCELLED
        scan.status = status
        scan.finished_at = timezone.now()
        scan.error_summary = message[:1000]
        if code is not None and status != ScanRun.Status.CANCELLED:
            _add_diagnostic(scan, code)
        source = scan.metadata.get("ip_source", {})
        if isinstance(source, dict) and isinstance(source.get("address"), str):
            rate = IPScanRateLimit.objects.select_for_update().filter(
                address=source["address"]
            ).first()
            interval = source.get("interval_seconds")
            if rate is not None and type(interval) is int and interval > 0:
                rate.next_allowed_at = max(
                    rate.next_allowed_at, timezone.now() + timedelta(seconds=interval)
                )
                rate.save(update_fields=["next_allowed_at"])
        scan.save(update_fields=["status", "finished_at", "error_summary", "metadata"])
        return scan


def scan_registered_ip_target(scan_run_id: int) -> ScanRun:
    scan = _start_scan(scan_run_id, kind=Asset.Kind.IP_ADDRESS, scanner_name="tcp-inventory")
    if scan.status != ScanRun.Status.RUNNING:
        return scan
    snapshot: Any = scan.metadata.get("ip_source") if isinstance(scan.metadata, dict) else None
    deadline = 0.0
    try:
        with _authorized_target(scan.asset_id, snapshot) as target:
            if (
                "scheduled_source" in scan.metadata
                and scan.metadata["scheduled_source"] != ip_schedule_snapshot(target)
            ):
                raise IPAuthorizationError
            ports = list(target.ports)
            timeout = target.timeout_seconds
            delay = target.port_delay_seconds
        deadline = time.monotonic() + timeout
        for index, port in enumerate(ports):
            if index:
                delay_until = min(deadline, time.monotonic() + delay)
                while time.monotonic() < delay_until:
                    if scan_cancellation_requested(scan.pk):
                        raise ScannerCancelled("Scan cancellation requested")
                    time.sleep(min(0.1, max(0.0, delay_until - time.monotonic())))
            if scan_cancellation_requested(scan.pk):
                raise ScannerCancelled("Scan cancellation requested")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScannerExecutionError("IP scan exceeded its total time limit")
            with _authorized_target(scan.asset_id, snapshot) as target:
                assert target.authorized_until is not None
                authorization_seconds = int(
                    (target.authorized_until - timezone.now()).total_seconds()
                )
                if authorization_seconds < 2:
                    raise IPAuthorizationError
                observation = scan_tcp_port(
                    address=target.address, port=port,
                    timeout_seconds=min(math.ceil(remaining), 30, authorization_seconds - 1),
                    cancel_check=lambda: (
                        scan_cancellation_requested(scan.pk) or not target.is_authorized
                        or time.monotonic() >= deadline
                    ),
                )
                if not target.is_authorized:
                    raise IPAuthorizationError
                PortObservation.objects.create(
                    scan_run=scan, port=observation.port, state=observation.state,
                    service=observation.service, product=observation.product,
                    version=observation.version, detection=observation.detection,
                )
                if observation.scanner_version:
                    ScanRun.objects.filter(pk=scan.pk).update(
                        scanner_version=observation.scanner_version
                    )
        return _finish(scan.pk, status=ScanRun.Status.SUCCEEDED)
    except ScannerCancelled:
        if scan_cancellation_requested(scan.pk):
            return _finish(scan.pk, status=ScanRun.Status.CANCELLED)
        if time.monotonic() >= deadline:
            return _finish(
                scan.pk,
                status=ScanRun.Status.PARTIAL if scan.ports.exists() else ScanRun.Status.FAILED,
                message="IP scan exceeded its total time limit.",
                code=ScanRun.Diagnostic.IP_SCAN_UNAVAILABLE,
            )
        return _finish(
            scan.pk,
            status=ScanRun.Status.PARTIAL if scan.ports.exists() else ScanRun.Status.FAILED,
            message="IP authorization expired during the scan.",
            code=ScanRun.Diagnostic.IP_AUTHORIZATION_INVALID,
        )
    except IPAuthorizationError:
        return _finish(
            scan.pk,
            status=ScanRun.Status.PARTIAL if scan.ports.exists() else ScanRun.Status.FAILED,
            message="IP authorization or scope changed; remaining ports were not scanned.",
            code=ScanRun.Diagnostic.IP_AUTHORIZATION_INVALID,
        )
    except ScannerExecutionError as error:
        return _finish(
            scan.pk,
            status=ScanRun.Status.PARTIAL if scan.ports.exists() else ScanRun.Status.FAILED,
            message=str(error), code=ScanRun.Diagnostic.IP_SCAN_UNAVAILABLE, allow_cancel=False,
        )
