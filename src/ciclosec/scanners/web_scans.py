"""Authorized orchestration of bounded web posture and offline OpenAPI checks."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from django.db import transaction
from django.utils import timezone

from ciclosec.assets.models import Asset, OpenAPIDocument, WebTarget
from ciclosec.assets.web_targets import web_scan_snapshot, web_schedule_snapshot
from ciclosec.common.settings_service import get_effective_config
from ciclosec.findings.models import Finding
from ciclosec.scanners.adapters import NormalizedFinding
from ciclosec.scanners.process import ScannerCancelled
from ciclosec.scanners.services import (
    _add_diagnostic,
    _record_failure,
    _reevaluate_scan_findings,
    _start_scan,
    persist_findings,
)
from ciclosec.scanners.spectral import SpectralCleanupError, SpectralError, scan_openapi
from ciclosec.scanners.web_probes import probe_target
from ciclosec.scans.models import ScanRun
from ciclosec.scans.services import scan_cancellation_requested


class WebAuthorizationError(Exception):
    """The registered scope or its proof no longer matches the queued request."""


@contextmanager
def _authorized_target(asset_id: int, snapshot: object) -> Iterator[WebTarget]:
    with transaction.atomic():
        asset = Asset.objects.select_for_update().filter(pk=asset_id).first()
        target = WebTarget.objects.select_for_update().filter(asset_id=asset_id).first()
        if (
            asset is None
            or target is None
            or not asset.enabled
            or asset.kind not in (Asset.Kind.DOMAIN, Asset.Kind.WEB_SERVICE)
            or not target.is_verified
            or not isinstance(snapshot, dict)
        ):
            raise WebAuthorizationError
        target.asset = asset
        if web_scan_snapshot(target) != snapshot:
            raise WebAuthorizationError
        yield target


def _finding(
    *, source: str, kind: str, code: str, title: str, severity: str, line: int | None = None,
    column: int | None = None,
) -> NormalizedFinding:
    identity = "\0".join((source, code, title, str(line or ""), str(column or "")))
    return NormalizedFinding(
        source=source,
        kind=kind,
        fingerprint=hashlib.sha256(identity.encode()).hexdigest(),
        external_id=code,
        package_name="",
        package_version="",
        severity=severity,
        title=title,
        affected_range="",
        fixed_version="",
        source_path="openapi.normalized.json" if source == "spectral" else "",
        line_number=line,
        evidence={"rule_id": code, **({"normalized_column": column} if column else {})},
    )


def scan_registered_web_target(scan_run_id: int) -> ScanRun:
    """Run only against the exact proof and source captured at admission."""
    scan = _start_scan(
        scan_run_id,
        kind=(Asset.Kind.DOMAIN, Asset.Kind.WEB_SERVICE),
        scanner_name="web-posture",
    )
    if scan.status != ScanRun.Status.RUNNING:
        return scan
    snapshot = scan.metadata.get("web_source") if isinstance(scan.metadata, dict) else None
    try:
        with _authorized_target(scan.asset_id, snapshot) as target:
            if (
                "scheduled_source" in scan.metadata
                and scan.metadata["scheduled_source"] != web_schedule_snapshot(target)
            ):
                raise WebAuthorizationError
            kind, host, scheme, port, path_scope = (
                target.asset.kind,
                target.host,
                target.scheme,
                target.port,
                target.path_scope,
            )
            document = OpenAPIDocument.objects.filter(target=target).first()
            document_content = None
            if document:
                document_content = bytes(document.content)
                if hashlib.sha256(document_content).hexdigest() != document.sha256:
                    raise WebAuthorizationError
            document_current = not document or document.target_revision == target.source_revision

        @contextmanager
        def authorize() -> Iterator[None]:
            with _authorized_target(scan.asset_id, snapshot):
                if scan_cancellation_requested(scan.pk):
                    raise ScannerCancelled("Web scan cancellation requested")
                yield

        started = time.monotonic()
        result = probe_target(
            kind=kind, host=host, scheme=scheme, port=port, path_scope=path_scope,
            authorize=authorize,
        )
        elapsed = max(0, round((time.monotonic() - started) * 1000))
        findings = [
            _finding(
                source="web_posture", kind=Finding.Kind.CODE_SECURITY,
                code=item.code, title=item.description, severity="UNKNOWN",
            )
            for item in result.findings
        ]
        checks = {
            name: {"status": check.status, "value": check.value}
            for name, check in result.checks.items()
        }
        partial = any(check.status == "unavailable" for check in result.checks.values())
        warnings = list(result.warnings)
        if partial:
            _add_diagnostic(scan, ScanRun.Diagnostic.WEB_PROBE_UNAVAILABLE)
        source_results: dict[str, dict[str, Any]] = {
            "web_posture": {
                "status": "partial" if partial else "available",
                "finding_count": len(findings),
            }
        }
        executions: dict[str, dict[str, Any]] = {
            "web_posture": {
                **source_results["web_posture"],
                "version": "1",
                "duration_ms": elapsed,
                "diagnostic": ScanRun.Diagnostic.WEB_PROBE_UNAVAILABLE if partial else None,
            }
        }
        spectral_version = None
        if document_content is None:
            source_results["spectral"] = {"status": "skipped", "finding_count": None}
        elif not document_current:
            partial = True
            warnings.append("OpenAPI document belongs to a previous target scope.")
            _add_diagnostic(scan, ScanRun.Diagnostic.SPECTRAL_UNAVAILABLE)
            source_results["spectral"] = {"status": "unavailable", "finding_count": None}
        else:
            started = time.monotonic()
            docker = get_effective_config().docker
            try:
                if not docker.enabled or not docker.allow_local_daemon:
                    raise SpectralError("Local Docker daemon is not authorized")
                with authorize():
                    pass
                spectral = scan_openapi(
                    document_content,
                    timeout_seconds=min(
                        get_effective_config().scanning.execution.timeout_seconds, 600
                    ),
                    cancel_check=lambda: scan_cancellation_requested(scan.pk),
                )
                spectral_version = spectral.version
                spectral_findings = [
                    _finding(
                        source="spectral", kind=Finding.Kind.CODE_QUALITY,
                        code=item.rule, title=item.title,
                        severity={
                            "ERROR": "HIGH",
                            "WARNING": "MEDIUM",
                            "INFO": "LOW",
                            "HINT": "INFORMATIONAL",
                        }[item.severity],
                        line=item.location[0] + 1,
                        column=item.location[1] + 1,
                    )
                    for item in spectral.findings
                ]
                findings.extend(spectral_findings)
                source_results["spectral"] = {
                    "status": "available", "finding_count": len(spectral_findings)
                }
            except SpectralCleanupError:
                raise
            except SpectralError:
                partial = True
                warnings.append("Offline Spectral analysis unavailable or Docker not authorized.")
                _add_diagnostic(scan, ScanRun.Diagnostic.SPECTRAL_UNAVAILABLE)
                source_results["spectral"] = {"status": "unavailable", "finding_count": None}
            executions["spectral"] = {
                **source_results["spectral"],
                "version": spectral_version,
                "duration_ms": max(0, round((time.monotonic() - started) * 1000)),
                "diagnostic": (
                    ScanRun.Diagnostic.SPECTRAL_UNAVAILABLE
                    if source_results["spectral"]["status"] == "unavailable" else None
                ),
            }
        with _authorized_target(scan.asset_id, snapshot):
            current = ScanRun.objects.select_for_update().get(pk=scan.pk)
            if not isinstance(current.metadata, dict):
                raise ValueError("Scan metadata is invalid")
            if current.metadata.get("cancel_requested_by_user_id") is not None:
                current.status = ScanRun.Status.CANCELLED
                current.finished_at = timezone.now()
                current.save(update_fields=["status", "finished_at"])
                return current
            if current.status != ScanRun.Status.RUNNING:
                return current
            scan.status = ScanRun.Status.PARTIAL if partial else ScanRun.Status.SUCCEEDED
            scan.finished_at = timezone.now()
            scan.scanner_version = (
                f"web-posture 1; Spectral {spectral_version}"
                if spectral_version else "web-posture 1"
            )
            scan.warnings = warnings
            scan.metadata = {
                **current.metadata,
                **({"diagnostic_codes": scan.metadata["diagnostic_codes"]}
                   if "diagnostic_codes" in scan.metadata else {}),
                "web_checks": checks,
                "source_results": source_results,
                "scanner_executions": executions,
                "finding_count": len(findings),
            }
            scan.save(
                update_fields=["status", "finished_at", "scanner_version", "warnings", "metadata"]
            )
            persist_findings(scan, findings)
        _reevaluate_scan_findings(scan)
    except SpectralCleanupError:
        with transaction.atomic():
            scan = ScanRun.objects.select_for_update().get(pk=scan.pk)
            if scan.status == ScanRun.Status.RUNNING:
                _record_failure(
                    scan,
                    "Spectral cleanup could not be confirmed; inspect the worker before retrying.",
                    ScanRun.Diagnostic.SPECTRAL_UNAVAILABLE,
                )
    except (WebAuthorizationError, ScannerCancelled) as error:
        with transaction.atomic():
            scan = ScanRun.objects.select_for_update().get(pk=scan.pk)
            if scan.status != ScanRun.Status.RUNNING:
                return scan
            if scan_cancellation_requested(scan.pk):
                scan.status = ScanRun.Status.CANCELLED
                scan.finished_at = timezone.now()
                scan.save(update_fields=["status", "finished_at"])
            elif isinstance(error, WebAuthorizationError):
                _record_failure(
                    scan,
                    "Web target authorization changed or expired; results were discarded.",
                    ScanRun.Diagnostic.WEB_AUTHORIZATION_INVALID,
                )
            else:
                raise
    return scan
