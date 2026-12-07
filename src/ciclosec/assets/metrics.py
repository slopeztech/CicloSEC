"""Immutable project metric snapshots and comparable trend views."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Avg, Count, OuterRef, Subquery

from ciclosec.assets.access import (
    _lock_access_state,
    project_isolation_enabled,
    require_project_permission,
)
from ciclosec.assets.models import (
    Asset,
    Project,
    ProjectMetricSnapshot,
    ProjectVersion,
)
from ciclosec.findings.models import (
    Finding,
    RiskAssessment,
    SecurityPolicyEvaluation,
    SecurityPolicyViolation,
)
from ciclosec.inventory.models import ComponentOccurrence
from ciclosec.scans.models import ScanRun

CALCULATION_VERSION = "metrics-v1"
MAX_PAGE_SIZE = 100
_METRIC_SCAN_STATUSES = (ScanRun.Status.SUCCEEDED, ScanRun.Status.PARTIAL)


def _authorized_project(
    actor_id: int | None,
    project_id: int,
    *,
    write: bool,
) -> tuple[Project, AbstractUser | None]:
    actor = _lock_access_state(actor_id) if actor_id is not None else None
    isolation = project_isolation_enabled()
    if isolation:
        if actor_id is None:
            raise PermissionError("An authenticated project identity is required.")
        require_project_permission(
            actor_id,
            project_id,
            "operate" if write else "read",
        )
    elif write and (actor is None or not (actor.is_staff or actor.is_superuser)):
        raise PermissionError("An active operator is required to capture project metrics.")

    project = Project.objects.select_for_update().filter(pk=project_id).first()
    if project is None:
        raise Project.DoesNotExist
    return project, actor


def _count_by(queryset: Any, field: str, values: tuple[str, ...]) -> dict[str, int]:
    counts = dict.fromkeys(values, 0)
    for row in queryset.values(field).annotate(total=Count("pk")):
        key = row[field]
        if key in counts:
            counts[key] = row["total"]
    return counts


def _snapshot_record(snapshot: ProjectMetricSnapshot) -> dict[str, Any]:
    return {
        "id": snapshot.pk,
        "project_id": snapshot.project_id,
        "project_version_id": snapshot.project_version_id,
        "captured_by_id": snapshot.captured_by_id,
        "captured_at": snapshot.captured_at,
        "calculation_version": snapshot.calculation_version,
        "source_fingerprint": snapshot.source_fingerprint,
        "rules": snapshot.rules,
        "coverage": snapshot.coverage,
        "metrics": snapshot.metrics,
    }


def _numeric_delta(before: object, after: object) -> object:
    if isinstance(before, bool) or isinstance(after, bool):
        return None
    if isinstance(before, (int, float)) and isinstance(after, (int, float)):
        if isinstance(before, float) or isinstance(after, float):
            return round(after - before, 2)
        return after - before
    if isinstance(before, Mapping) and isinstance(after, Mapping):
        return {
            key: _numeric_delta(before.get(key), after.get(key))
            for key in before.keys() | after.keys()
        }
    return None


@transaction.atomic
def capture_project_metric_snapshot(
    *,
    actor_id: int,
    project_id: int,
    project_version_id: int | None = None,
) -> dict[str, Any]:
    project, actor = _authorized_project(actor_id, project_id, write=True)
    if actor is None:
        raise PermissionError("An active account is required to capture metrics.")
    project_version = None
    if project_version_id is not None:
        project_version = ProjectVersion.objects.filter(
            pk=project_version_id,
            project_id=project.pk,
        ).first()
        if project_version is None:
            raise ValidationError({"project_version_id": "Version does not belong to project."})

    scan_scope = ScanRun.objects.filter(asset__project_id=project.pk)
    eligible_assets = Asset.objects.filter(project_id=project.pk, enabled=True)
    if project_version is not None:
        scan_scope = scan_scope.filter(project_version_id=project_version.pk)
        eligible_assets = eligible_assets.filter(pk__in=scan_scope.values("asset_id"))

    latest_scan_id = Subquery(
        scan_scope.filter(asset_id=OuterRef("pk")).order_by("-created_at", "-pk").values("pk")[:1]
    )
    latest_rows = list(
        eligible_assets.annotate(latest_scan_id=latest_scan_id).values_list("pk", "latest_scan_id")
    )
    latest_scan_ids = [scan_id for _asset_id, scan_id in latest_rows if scan_id is not None]
    latest_scans = list(
        ScanRun.objects.filter(pk__in=latest_scan_ids)
        .order_by("pk")
        .values_list("pk", "status", "created_at", "finished_at")
    )
    status_counts = _count_by(
        ScanRun.objects.filter(pk__in=latest_scan_ids),
        "status",
        tuple(ScanRun.Status.values),
    )
    included_scan_ids = [
        scan_id
        for scan_id, status, _created, _finished in latest_scans
        if status in _METRIC_SCAN_STATUSES
    ]
    included_assets = len(included_scan_ids)
    enabled_assets = len(latest_rows)
    partial_assets = status_counts[ScanRun.Status.PARTIAL]
    complete_assets = status_counts[ScanRun.Status.SUCCEEDED]
    coverage = {
        "basis": (
            "latest_scan_per_enabled_project_asset"
            if project_version is None
            else "latest_scan_per_enabled_asset_assigned_to_project_version"
        ),
        "enabled_assets": enabled_assets,
        "included_assets": included_assets,
        "succeeded_assets": complete_assets,
        "partial_assets": partial_assets,
        "unavailable_assets": enabled_assets - included_assets,
        "latest_scan_status_counts": status_counts,
        "complete": enabled_assets > 0 and enabled_assets == complete_assets,
    }

    vulnerability_queryset = Finding.objects.filter(
        scan_run_id__in=included_scan_ids,
        kind=Finding.Kind.VULNERABILITY,
    )
    vulnerability_counts = _count_by(
        vulnerability_queryset,
        "affected_status",
        tuple(Finding.AffectedStatus.values),
    )
    risk_queryset = RiskAssessment.objects.filter(
        finding__scan_run_id__in=included_scan_ids,
        finding__kind=Finding.Kind.VULNERABILITY,
    )
    risk_counts = _count_by(risk_queryset, "level", tuple(RiskAssessment.Level.values))
    mean_score = risk_queryset.aggregate(mean=Avg("score"))["mean"]
    policy_violations = SecurityPolicyViolation.objects.filter(
        evaluation__scan_run_id__in=included_scan_ids
    )
    policy_violation_states = _count_by(
        policy_violations,
        "state",
        tuple(SecurityPolicyViolation.State.values),
    )
    policy_versions = list(
        SecurityPolicyEvaluation.objects.filter(scan_run_id__in=included_scan_ids)
        .values_list("policy_version__policy_id", "policy_version__version")
        .distinct()
        .order_by("policy_version__policy_id", "policy_version__version")
    )
    risk_policy_versions = sorted(set(risk_queryset.values_list("policy_version", flat=True)))
    metrics = {
        "components": {
            "occurrences": ComponentOccurrence.objects.filter(
                sbom_document__scan_run_id__in=included_scan_ids
            ).count(),
            "unique_components": (
                ComponentOccurrence.objects.filter(sbom_document__scan_run_id__in=included_scan_ids)
                .values("component_id")
                .distinct()
                .count()
            ),
        },
        "vulnerabilities": {
            "total": vulnerability_queryset.count(),
            "affected_status": vulnerability_counts,
        },
        "risk": {
            "assessments": risk_queryset.count(),
            "levels": risk_counts,
            "mean_score": round(float(mean_score), 2) if mean_score is not None else None,
        },
        "policy_violations": {
            "total": policy_violations.count(),
            "states": policy_violation_states,
        },
    }
    rules = {
        "calculation_version": CALCULATION_VERSION,
        "scan_selection": "latest scan per eligible asset",
        "metric_scan_statuses": list(_METRIC_SCAN_STATUSES),
        "risk_policy_versions": risk_policy_versions,
        "policy_versions": [
            {"policy_id": policy_id, "version": version} for policy_id, version in policy_versions
        ],
    }
    scan_manifest = [
        {
            "id": scan_id,
            "status": status,
            "created_at": created_at.isoformat(),
            "finished_at": finished_at.isoformat() if finished_at is not None else None,
        }
        for scan_id, status, created_at, finished_at in latest_scans
    ]
    fingerprint_payload = {
        "eligible_asset_ids": sorted(asset_id for asset_id, _scan_id in latest_rows),
        "scan_manifest": scan_manifest,
        "rules": rules,
        "coverage": coverage,
        "metrics": metrics,
    }
    fingerprint = hashlib.sha256(
        json.dumps(fingerprint_payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    snapshot = ProjectMetricSnapshot.objects.create(
        project=project,
        project_version=project_version,
        captured_by_id=actor_id,
        calculation_version=CALCULATION_VERSION,
        source_fingerprint=fingerprint,
        rules=rules,
        coverage=coverage,
        metrics=metrics,
    )
    return _snapshot_record(snapshot)


@transaction.atomic
def list_project_metric_snapshots(
    *,
    actor_id: int | None,
    project_id: int,
    project_version_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
        raise ValidationError({"limit": "Limit must be 1–100 and offset must be non-negative."})
    project, _actor = _authorized_project(actor_id, project_id, write=False)
    queryset = ProjectMetricSnapshot.objects.filter(project=project)
    if project_version_id is not None:
        if not ProjectVersion.objects.filter(pk=project_version_id, project=project).exists():
            raise ValidationError({"project_version_id": "Version does not belong to project."})
        queryset = queryset.filter(project_version_id=project_version_id)
    total = queryset.count()
    return {
        "project_id": project.pk,
        "project_version_id": project_version_id,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            _snapshot_record(snapshot)
            for snapshot in queryset.order_by("-captured_at", "-pk")[offset : offset + limit]
        ],
    }


@transaction.atomic
def compare_project_metric_snapshots(
    *,
    actor_id: int | None,
    project_id: int,
    before_id: int,
    after_id: int,
) -> dict[str, Any]:
    project, _actor = _authorized_project(actor_id, project_id, write=False)
    before = ProjectMetricSnapshot.objects.filter(project=project, pk=before_id).first()
    after = ProjectMetricSnapshot.objects.filter(project=project, pk=after_id).first()
    if before is None or after is None:
        raise ProjectMetricSnapshot.DoesNotExist
    if before.project_version_id != after.project_version_id:
        raise ValidationError("Snapshots must have the same project-version scope.")
    if before.calculation_version != after.calculation_version:
        raise ValidationError("Snapshots use different calculation versions.")
    if (before.captured_at, before.pk) >= (after.captured_at, after.pk):
        raise ValidationError("The before snapshot must precede the after snapshot.")
    return {
        "project_id": project.pk,
        "project_version_id": before.project_version_id,
        "before": _snapshot_record(before),
        "after": _snapshot_record(after),
        "delta": _numeric_delta(before.metrics, after.metrics),
    }


@transaction.atomic
def get_project_metric_trend(
    *,
    actor_id: int,
    project_id: int,
    project_version_id: int | None = None,
) -> dict[str, Any] | None:
    """Return the two latest authorized snapshots and their aggregate delta."""
    project, _actor = _authorized_project(actor_id, project_id, write=False)
    if (
        project_version_id is not None
        and not ProjectVersion.objects.filter(
            pk=project_version_id,
            project_id=project.pk,
        ).exists()
    ):
        raise ValidationError({"project_version_id": "Version does not belong to project."})

    snapshot_scope = ProjectMetricSnapshot.objects.filter(
        project=project,
        project_version_id=project_version_id,
    )
    latest = snapshot_scope.order_by("-captured_at", "-pk").first()
    if latest is None:
        return None
    previous = (
        snapshot_scope.filter(calculation_version=latest.calculation_version)
        .exclude(pk=latest.pk)
        .order_by("-captured_at", "-pk")
        .first()
    )
    latest_data = {
        "captured_at": latest.captured_at,
        "project_version_id": latest.project_version_id,
        "calculation_version": latest.calculation_version,
        "coverage": latest.coverage,
        "metrics": latest.metrics,
    }
    previous_data = (
        {
            "captured_at": previous.captured_at,
            "project_version_id": previous.project_version_id,
            "calculation_version": previous.calculation_version,
            "coverage": previous.coverage,
            "metrics": previous.metrics,
        }
        if previous is not None
        else None
    )
    delta: dict[str, Any] | None = None
    if previous is not None:
        raw_delta = _numeric_delta(previous.metrics, latest.metrics)
        if not isinstance(raw_delta, dict):
            raise ValidationError("Snapshot metric data is invalid.")
        delta = raw_delta
    return {
        "project_id": project.pk,
        "project_version_id": project_version_id,
        "latest": latest_data,
        "previous": previous_data,
        "delta": delta,
    }
