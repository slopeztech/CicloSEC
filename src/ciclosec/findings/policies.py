"""Deterministic, versioned software policy evaluation."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Literal

from django.contrib.admin.models import ADDITION, CHANGE, LogEntry
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Model, Q
from django.utils import timezone

from ciclosec.assets.access import require_asset_permission
from ciclosec.assets.models import Asset, Project
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.findings.models import (
    Finding,
    SecurityPolicy,
    SecurityPolicyEvaluation,
    SecurityPolicyException,
    SecurityPolicyVersion,
    SecurityPolicyViolation,
)
from ciclosec.intelligence.models import AdvisoryRecord, IntelligenceSource
from ciclosec.inventory.models import (
    ComponentLicenseDeclaration,
    LicenseGroup,
    SBOMDocument,
)
from ciclosec.notifications.models import NotificationEvent, NotificationRoute
from ciclosec.notifications.services import record_event
from ciclosec.scans.models import ScanRun

_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SEVERITY_ORDER = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "moderate": 3,
    "low": 2,
    "informational": 1,
    "info": 1,
    "negligible": 0,
}
_OUTCOMES = {"warn", "fail"}
_UNKNOWN_OUTCOMES = {"unknown", "warn", "fail"}
_SUPPORTED_RULE_FIELDS: dict[str, set[str]] = {
    "license_deny": {"identifiers", "license_group_ids"},
    "severity_threshold": {"minimum"},
    "kev": set(),
    "epss_threshold": {"threshold"},
    "component_deny": {"purls", "names"},
    "age_threshold": {"max_age_days"},
    "obsolete": set(),
}


def _validate_string_list(
    value: object,
    field: str,
    *,
    max_length: int = 255,
    allow_empty: bool = False,
) -> list[str]:
    if (
        not isinstance(value, list)
        or (not value and not allow_empty)
        or len(value) > 500
    ):
        raise ValidationError({field: "Provide a list of at most 500 strings."})
    normalized: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > max_length:
            raise ValidationError({field: "Each value must be a non-empty bounded string."})
        normalized.add(item.strip())
    return sorted(normalized, key=str.casefold)


def validate_policy_rules(rules: object) -> dict[str, Any]:
    """Validate a small declarative rule language; no expressions are executed."""
    if not isinstance(rules, dict) or set(rules) != {"rules"}:
        raise ValidationError({"rules": "Expected an object with a rules list."})
    items = rules["rules"]
    if not isinstance(items, list) or not items or len(items) > 100:
        raise ValidationError({"rules": "Provide between 1 and 100 rule objects."})

    normalized_rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError({"rules": "Every rule must be an object."})
        rule_id = item.get("id")
        kind = item.get("type")
        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
            raise ValidationError({"rules": "Rule IDs must be 1–64 safe characters."})
        if rule_id in seen_ids:
            raise ValidationError({"rules": "Rule IDs must be unique within a policy version."})
        if not isinstance(kind, str) or kind not in _SUPPORTED_RULE_FIELDS:
            raise ValidationError({"rules": f"Unsupported rule type for {rule_id}."})
        allowed = {
            "id", "type", "outcome", "on_unknown",
            *_SUPPORTED_RULE_FIELDS[kind],
        }
        if kind == "license_deny":
            allowed.update({"direct_identifiers", "license_group_snapshots"})
        if set(item) - allowed:
            raise ValidationError({"rules": f"Unsupported fields in rule {rule_id}."})
        outcome = item.get("outcome")
        on_unknown = item.get("on_unknown", "unknown")
        if outcome not in _OUTCOMES or on_unknown not in _UNKNOWN_OUTCOMES:
            raise ValidationError({"rules": f"Invalid outcome in rule {rule_id}."})
        rule: dict[str, Any] = {
            "id": rule_id,
            "type": kind,
            "outcome": outcome,
            "on_unknown": on_unknown,
        }

        if kind == "license_deny":
            direct_source = item.get("direct_identifiers", item.get("identifiers", []))
            identifiers = (
                _validate_string_list(direct_source, "identifiers")
                if direct_source else []
            )
            group_ids = item.get("license_group_ids", [])
            if (
                not isinstance(group_ids, list)
                or any(type(group_id) is not int or group_id < 1 for group_id in group_ids)
                or len(group_ids) > 100
            ):
                raise ValidationError({"license_group_ids": "Invalid license group IDs."})
            groups = {
                group.pk: group
                for group in LicenseGroup.objects.filter(pk__in=set(group_ids)).prefetch_related(
                    "members"
                )
            }
            if set(groups) != set(group_ids):
                raise ValidationError({"license_group_ids": "A license group does not exist."})
            snapshots: list[dict[str, Any]] = [
                {
                    "id": group.pk,
                    "name": group.name,
                    "identifiers": sorted(
                        group.members.values_list("license_identifier", flat=True),
                        key=str.casefold,
                    ),
                }
                for group in sorted(groups.values(), key=lambda value: value.pk)
            ]
            combined = set(identifiers)
            for snapshot in snapshots:
                combined.update(snapshot["identifiers"])
            if not combined:
                raise ValidationError({"rules": f"{rule_id} needs identifiers or a license group."})
            rule.update({
                "identifiers": sorted(combined, key=str.casefold),
                "direct_identifiers": identifiers,
                "license_group_ids": sorted(set(group_ids)),
                "license_group_snapshots": snapshots,
            })
        elif kind == "severity_threshold":
            minimum = item.get("minimum")
            if not isinstance(minimum, str) or minimum.casefold() not in _SEVERITY_ORDER:
                raise ValidationError({"minimum": "Use a supported severity level."})
            rule["minimum"] = minimum.casefold()
        elif kind == "epss_threshold":
            threshold = item.get("threshold")
            if (
                isinstance(threshold, bool)
                or not isinstance(threshold, (float, int))
                or not math.isfinite(threshold)
                or not 0 <= threshold <= 1
            ):
                raise ValidationError({"threshold": "EPSS threshold must be between 0 and 1."})
            rule["threshold"] = float(threshold)
        elif kind == "component_deny":
            purls = (
                _validate_string_list(
                    item["purls"], "purls", max_length=2048, allow_empty=True
                )
                if "purls" in item else []
            )
            names = (
                _validate_string_list(
                    item["names"], "names", max_length=512, allow_empty=True
                )
                if "names" in item else []
            )
            if not purls and not names:
                raise ValidationError({"rules": f"{rule_id} needs component names or PURLs."})
            rule.update({"purls": purls, "names": names})
        elif kind == "age_threshold":
            max_age_days = item.get("max_age_days")
            if type(max_age_days) is not int or not 1 <= max_age_days <= 36500:
                raise ValidationError({"max_age_days": "Use an age between 1 and 36500 days."})
            rule["max_age_days"] = max_age_days

        seen_ids.add(rule_id)
        normalized_rules.append(rule)
    return {"rules": normalized_rules}


def _audit_policy(actor_id: int, obj: Model, action: int, message: str) -> None:
    LogEntry.objects.create(
        user_id=actor_id,
        content_type=ContentType.objects.get_for_model(obj),
        object_id=str(obj.pk),
        object_repr=f"{obj._meta.label} #{obj.pk}",
        action_flag=action,
        change_message=message,
    )


@transaction.atomic
def create_policy(
    *,
    actor_id: int,
    name: str,
    scope: str,
    rules: object,
    project_id: int | None = None,
    tag_id: int | None = None,
) -> tuple[SecurityPolicy, SecurityPolicyVersion]:
    _lock_administrator(actor_id)
    policy = SecurityPolicy(
        name=name.strip(),
        scope=scope,
        project_id=project_id,
        tag_id=tag_id,
        created_by_id=actor_id,
    )
    policy.full_clean()
    policy.save()
    version = SecurityPolicyVersion(
        policy=policy,
        version=1,
        rules=validate_policy_rules(rules),
        created_by_id=actor_id,
    )
    version.full_clean()
    version.save()
    _audit_policy(actor_id, policy, ADDITION, "Security policy created (API)")
    _audit_policy(actor_id, version, ADDITION, "Security policy version 1 created (API)")
    return policy, version


@transaction.atomic
def create_policy_version(
    *, actor_id: int, policy_id: int, rules: object,
) -> SecurityPolicyVersion:
    _lock_administrator(actor_id)
    policy = SecurityPolicy.objects.select_for_update().get(pk=policy_id)
    current_version = policy.versions.order_by("-version").values_list("version", flat=True).first()
    version = SecurityPolicyVersion(
        policy=policy,
        version=(current_version or 0) + 1,
        rules=validate_policy_rules(rules),
        created_by_id=actor_id,
    )
    version.full_clean()
    version.save()
    _audit_policy(actor_id, version, ADDITION, f"Security policy version {version.version} created")
    return version


@transaction.atomic
def set_policy_enabled(*, actor_id: int, policy_id: int, enabled: bool) -> SecurityPolicy:
    _lock_administrator(actor_id)
    policy = SecurityPolicy.objects.select_for_update().get(pk=policy_id)
    if policy.enabled != enabled:
        policy.enabled = enabled
        policy.save(update_fields=["enabled", "updated_at"])
        _audit_policy(actor_id, policy, CHANGE, f"Security policy enabled={enabled}")
    return policy


def _policy_version(policy: SecurityPolicy) -> SecurityPolicyVersion | None:
    return policy.versions.order_by("-version").first()


def _policy_applies(policy: SecurityPolicy, project: Project | None) -> bool:
    if policy.scope == SecurityPolicy.Scope.GLOBAL:
        return True
    if project is None:
        return False
    if policy.scope == SecurityPolicy.Scope.TAG:
        if policy.tag_id is None:
            return False
        return project.tags.filter(pk=policy.tag_id).exists()
    current: Project | None = project
    while current is not None:
        if current.pk == policy.project_id:
            return True
        current = current.parent
    return False


def _scan_input(scan_run: ScanRun) -> dict[str, Any]:
    documents = list(
        SBOMDocument.objects.filter(scan_run=scan_run)
        .prefetch_related("occurrences__component", "occurrences__license_declarations")
        .order_by("format", "checksum_sha256")
    )
    occurrences: list[dict[str, Any]] = []
    for document in documents:
        for occurrence in document.occurrences.all():
            component_purl = occurrence.component.purl or ""
            occurrences.append({
                "sbom_checksum": document.checksum_sha256,
                "bom_ref": occurrence.bom_ref,
                "purl": component_purl,
                "name": occurrence.component.name,
                "ecosystem": occurrence.component.ecosystem,
                "version": occurrence.version,
                "relationship": occurrence.relationship,
                "licenses": [
                    {
                        "expression": declaration.normalized_expression,
                        "status": declaration.status,
                        "identifiers": declaration.license_identifiers,
                    }
                    for declaration in occurrence.license_declarations.all()
                ],
            })

    findings: list[dict[str, Any]] = []
    vulnerability_ids: set[int] = set()
    for finding in Finding.objects.filter(scan_run=scan_run).select_related(
        "vulnerability", "component_occurrence__component"
    ).order_by("fingerprint"):
        if finding.vulnerability_id is not None:
            vulnerability_ids.add(finding.vulnerability_id)
        findings.append({
            "fingerprint": finding.fingerprint,
            "kind": finding.kind,
            "external_id": finding.external_id,
            "canonical_id": (
                finding.vulnerability.canonical_id
                if finding.vulnerability is not None
                else ""
            ),
            "severity": finding.severity.casefold(),
            "package_name": finding.package_name,
            "package_version": finding.package_version,
            "component_purl": (
                finding.component_occurrence.component.purl
                if finding.component_occurrence is not None
                else ""
            ),
            "vulnerability_id": finding.vulnerability_id,
        })

    advisory_records = list(
        AdvisoryRecord.objects.filter(vulnerability_id__in=vulnerability_ids, is_active=True)
        .order_by("vulnerability_id", "provider", "external_id")
        .values("vulnerability_id", "provider", "external_id", "raw_record")
    )
    source_status = dict(
        IntelligenceSource.objects.filter(
            provider__in=[
                AdvisoryRecord.Provider.CISA_KEV,
                AdvisoryRecord.Provider.EPSS,
            ]
        ).values_list("provider", "status")
    )
    snapshot: dict[str, Any] = {
        "scan_status": scan_run.status,
        "scan_warnings": scan_run.warnings,
        "sboms": [
            {"format": document.format, "checksum_sha256": document.checksum_sha256}
            for document in documents
        ],
        "occurrences": occurrences,
        "findings": findings,
        "advisories": advisory_records,
        "intelligence_status": source_status,
    }
    return {
        "snapshot": snapshot,
        "findings": findings,
        "occurrences": occurrences,
        "advisories": advisory_records,
        "intelligence_status": source_status,
        "has_sbom": bool(documents),
    }


def _matching_exception(
    *,
    policy_version_id: int,
    rule_id: str,
    asset: Asset,
    component_purl: str,
    now: datetime,
) -> SecurityPolicyException | None:
    exceptions = SecurityPolicyException.objects.filter(
        policy_version_id=policy_version_id,
        rule_id=rule_id,
        revoked_at__isnull=True,
        expires_at__gt=now,
    ).order_by("expires_at", "pk")
    for exception in exceptions:
        if (
            exception.scope == SecurityPolicyException.Scope.ASSET
            and exception.asset_id == asset.pk
        ):
            return exception
        if (
            exception.scope == SecurityPolicyException.Scope.PROJECT
            and exception.project_id == asset.project_id
        ):
            return exception
        if (
            exception.scope == SecurityPolicyException.Scope.COMPONENT
            and exception.project_id == asset.project_id
            and exception.component_purl == component_purl
        ):
            return exception
    return None


def _rule_evidence(
    rule: Mapping[str, Any], inputs: Mapping[str, Any], asset: Asset,
) -> tuple[Literal["clear", "triggered", "unknown"], list[dict[str, Any]]]:
    kind = str(rule["type"])
    findings: Sequence[Mapping[str, Any]] = inputs["findings"]
    occurrences: Sequence[Mapping[str, Any]] = inputs["occurrences"]
    evidence: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []

    if kind == "license_deny":
        denied = {identifier.casefold() for identifier in rule["identifiers"]}
        if not inputs["has_sbom"]:
            return "unknown", [{"reason": "No SBOM is available for license evaluation."}]
        for item in occurrences:
            declarations = item["licenses"]
            if not declarations:
                uncertain.append({
                    "component": item["name"],
                    "purl": item["purl"],
                    "version": item["version"],
                    "reason": "No license declaration is available.",
                })
                continue
            identifiers = {
                identifier
                for declaration in declarations
                for identifier in declaration["identifiers"]
            }
            matched = sorted(
                (identifier for identifier in identifiers if identifier.casefold() in denied),
                key=str.casefold,
            )
            if matched:
                evidence.append({
                    "component": item["name"],
                    "purl": item["purl"],
                    "version": item["version"],
                    "license_identifiers": matched,
                })
            elif any(
                declaration["status"] not in (
                    ComponentLicenseDeclaration.Status.VALID,
                    ComponentLicenseDeclaration.Status.CUSTOM,
                )
                for declaration in declarations
            ):
                uncertain.append({
                    "component": item["name"],
                    "purl": item["purl"],
                    "version": item["version"],
                    "reason": "One or more license declarations are unresolved.",
                })
    elif kind == "component_deny":
        denied_purls = {value.casefold() for value in rule["purls"]}
        denied_names = {value.casefold() for value in rule["names"]}
        for item in occurrences:
            if (
                item["purl"].casefold() in denied_purls
                or item["name"].casefold() in denied_names
            ):
                evidence.append({
                    "component": item["name"],
                    "purl": item["purl"],
                    "version": item["version"],
                })
    elif kind == "severity_threshold":
        minimum = _SEVERITY_ORDER[rule["minimum"]]
        for finding in findings:
            if finding["kind"] != Finding.Kind.VULNERABILITY:
                continue
            severity = finding["severity"]
            if severity not in _SEVERITY_ORDER:
                uncertain.append({
                    "identifier": finding["external_id"],
                    "severity": severity,
                    "reason": "Vulnerability severity is unavailable or unrecognized.",
                })
            elif _SEVERITY_ORDER[severity] >= minimum:
                evidence.append({
                    "identifier": finding["external_id"],
                    "severity": severity,
                    "component": finding["package_name"],
                    "version": finding["package_version"],
                    "purl": finding["component_purl"],
                })
    elif kind in {"kev", "epss_threshold"}:
        provider = (
            AdvisoryRecord.Provider.CISA_KEV
            if kind == "kev"
            else AdvisoryRecord.Provider.EPSS
        )
        records_by_vulnerability: dict[int, list[Mapping[str, Any]]] = {}
        for record in inputs["advisories"]:
            if record["provider"] == provider:
                records_by_vulnerability.setdefault(record["vulnerability_id"], []).append(record)
        source_current = (
            inputs["intelligence_status"].get(provider) == IntelligenceSource.Status.CURRENT
        )
        for finding in findings:
            if finding["kind"] != Finding.Kind.VULNERABILITY:
                continue
            vulnerability_id = finding["vulnerability_id"]
            records = records_by_vulnerability.get(vulnerability_id, []) if vulnerability_id else []
            item_evidence = {
                "identifier": finding["canonical_id"] or finding["external_id"],
                "component": finding["package_name"],
                "version": finding["package_version"],
                "purl": finding["component_purl"],
            }
            if kind == "kev":
                if records:
                    evidence.append({**item_evidence, "source": "CISA KEV"})
                elif not source_current or vulnerability_id is None:
                    uncertain.append({
                        **item_evidence,
                        "reason": "KEV coverage is unknown for this vulnerability.",
                    })
            elif records:
                scores = [
                    record["raw_record"].get("epss")
                    for record in records
                    if isinstance(record["raw_record"], dict)
                ]
                valid_scores = [
                    score for score in scores
                    if isinstance(score, (int, float))
                    and not isinstance(score, bool)
                    and math.isfinite(score)
                    and 0 <= score <= 1
                ]
                if not valid_scores:
                    uncertain.append({
                        **item_evidence,
                        "reason": "EPSS score is malformed.",
                    })
                elif max(valid_scores) >= rule["threshold"]:
                    evidence.append({
                        **item_evidence,
                        "epss": max(valid_scores),
                        "threshold": rule["threshold"],
                    })
            elif not source_current or vulnerability_id is None:
                uncertain.append({
                    **item_evidence,
                    "reason": "EPSS coverage is unknown for this vulnerability.",
                })
    elif kind in {"age_threshold", "obsolete"}:
        for item in occurrences:
            uncertain.append({
                "component": item["name"],
                "purl": item["purl"],
                "version": item["version"],
                "reason": "No trusted release-date or latest-version data is available.",
            })

    if evidence:
        return "triggered", evidence + uncertain
    if uncertain:
        return "unknown", uncertain
    return "clear", []


def _evaluate_version(
    *,
    policy_version: SecurityPolicyVersion,
    scan_run: ScanRun,
    inputs: Mapping[str, Any],
    input_sha256: str,
    evaluation_time: datetime,
) -> SecurityPolicyEvaluation:
    existed = SecurityPolicyEvaluation.objects.filter(
        policy_version=policy_version,
        scan_run=scan_run,
        input_sha256=input_sha256,
    ).first()
    if existed is not None:
        return existed

    partial = (
        scan_run.status != ScanRun.Status.SUCCEEDED
        or bool(scan_run.warnings)
    )
    rule_results: list[tuple[dict[str, Any], str, str, list[dict[str, Any]], int | None]] = []
    for rule in policy_version.rules["rules"]:
        initial_state, evidence = _rule_evidence(rule, inputs, scan_run.asset)
        state: str = initial_state
        exception_id: int | None = None
        if state == "triggered":
            remaining: list[dict[str, Any]] = []
            all_exception_ids: set[int] = set()
            for item in evidence:
                exception = _matching_exception(
                    policy_version_id=policy_version.pk,
                    rule_id=rule["id"],
                    asset=scan_run.asset,
                    component_purl=str(item.get("purl", "")),
                    now=evaluation_time,
                )
                if exception is None:
                    remaining.append(item)
                else:
                    all_exception_ids.add(exception.pk)
                    remaining.append({**item, "exception_id": exception.pk})
            unsuppressed = [
                item for item in remaining if "exception_id" not in item
            ]
            if evidence and not unsuppressed:
                state = "excepted"
                exception_id = min(all_exception_ids) if all_exception_ids else None
            evidence = remaining
        if state == "clear" or state == "excepted":
            outcome = SecurityPolicyEvaluation.Outcome.PASS
        elif state == "triggered":
            outcome = rule["outcome"]
        else:
            outcome = rule["on_unknown"]
        rule_results.append((rule, state, outcome, evidence, exception_id))

    outcomes = [result[2] for result in rule_results]
    outcome = next(
        (
            value
            for value in (
                SecurityPolicyEvaluation.Outcome.FAIL,
                SecurityPolicyEvaluation.Outcome.WARN,
                SecurityPolicyEvaluation.Outcome.UNKNOWN,
            )
            if value in outcomes
        ),
        SecurityPolicyEvaluation.Outcome.PASS,
    )
    if partial and outcome == SecurityPolicyEvaluation.Outcome.PASS:
        outcome = SecurityPolicyEvaluation.Outcome.UNKNOWN

    evaluation, created = SecurityPolicyEvaluation.objects.get_or_create(
        policy_version=policy_version,
        scan_run=scan_run,
        input_sha256=input_sha256,
        defaults={
            "asset": scan_run.asset,
            "outcome": outcome,
            "execution_status": "partial" if partial else "complete",
            "summary": {
                "partial_reasons": (
                    ["Scan did not complete successfully or reported warnings."]
                    if partial else []
                ),
                "rule_count": len(rule_results),
            },
        },
    )
    if created:
        SecurityPolicyViolation.objects.bulk_create(
            [
                SecurityPolicyViolation(
                    evaluation=evaluation,
                    rule_id=rule["id"],
                    outcome=rule_outcome,
                    state=(
                        SecurityPolicyViolation.State.EXCEPTED
                        if state == "excepted"
                        else state
                    ),
                    evidence=evidence,
                    exception_id=exception_id,
                )
                for rule, state, rule_outcome, evidence, exception_id in rule_results
            ]
        )
        if (
            outcome in {
                SecurityPolicyEvaluation.Outcome.FAIL,
                SecurityPolicyEvaluation.Outcome.WARN,
            }
            and scan_run.asset.project_id is not None
        ):
            record_event(
                event_type=NotificationRoute.EventType.POLICY_VIOLATION,
                dedupe_key=f"policy-evaluation:{evaluation.pk}",
                project_id=scan_run.asset.project_id,
                severity=(
                    NotificationEvent.Severity.HIGH
                    if outcome == SecurityPolicyEvaluation.Outcome.FAIL
                    else NotificationEvent.Severity.MEDIUM
                ),
                payload={
                    "evaluation_id": evaluation.pk,
                    "asset_id": scan_run.asset_id,
                    "scan_run_id": scan_run.pk,
                    "outcome": outcome,
                },
            )
    return evaluation


@transaction.atomic
def evaluate_scan_policies(
    *,
    asset_id: int,
    scan_run_id: int,
    actor_id: int | None = None,
    permission: Literal["read", "operate"] = "operate",
) -> dict[str, Any]:
    """Evaluate every applicable current policy version for one authorized scan."""
    asset = (
        require_asset_permission(actor_id, asset_id, permission)
        if actor_id is not None
        else Asset.objects.select_for_update().get(pk=asset_id)
    )
    scan_run = ScanRun.objects.select_for_update().get(pk=scan_run_id, asset_id=asset.pk)
    project = asset.project
    policies = [
        policy
        for policy in SecurityPolicy.objects.filter(enabled=True)
        .select_related("project", "tag")
        .prefetch_related("versions")
        if _policy_applies(policy, project)
    ]
    inputs = _scan_input(scan_run)
    evaluation_time = timezone.now()
    versions = [
        version
        for policy in policies
        if (version := _policy_version(policy)) is not None
    ]
    active_exceptions = list(
        SecurityPolicyException.objects.filter(
            policy_version__in=versions,
            revoked_at__isnull=True,
            expires_at__gt=evaluation_time,
        )
        .filter(
            Q(scope=SecurityPolicyException.Scope.ASSET, asset_id=asset.pk)
            | Q(scope=SecurityPolicyException.Scope.PROJECT, project_id=asset.project_id)
            | Q(scope=SecurityPolicyException.Scope.COMPONENT, project_id=asset.project_id)
        )
        .order_by("policy_version_id", "rule_id", "expires_at", "pk")
        .values(
            "id", "policy_version_id", "rule_id", "scope", "project_id", "asset_id",
            "component_purl", "expires_at",
        )
    )
    inputs["snapshot"]["active_exceptions"] = [
        {
            **item,
            "expires_at": item["expires_at"].isoformat(),
        }
        for item in active_exceptions
    ]
    canonical = json.dumps(
        inputs["snapshot"],
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    input_sha256 = hashlib.sha256(canonical).hexdigest()

    results: list[SecurityPolicyEvaluation] = []
    for version in versions:
        results.append(_evaluate_version(
            policy_version=version,
            scan_run=scan_run,
            inputs=inputs,
            input_sha256=input_sha256,
            evaluation_time=evaluation_time,
        ))
    outcomes = [result.outcome for result in results]
    overall = next(
        (
            value
            for value in (
                SecurityPolicyEvaluation.Outcome.FAIL,
                SecurityPolicyEvaluation.Outcome.WARN,
                SecurityPolicyEvaluation.Outcome.UNKNOWN,
            )
            if value in outcomes
        ),
        SecurityPolicyEvaluation.Outcome.UNKNOWN
        if not results
        else SecurityPolicyEvaluation.Outcome.PASS,
    )
    return {
        "asset_id": asset.pk,
        "scan_run_id": scan_run.pk,
        "input_sha256": input_sha256,
        "outcome": overall,
        "execution_status": (
            "partial"
            if any(result.execution_status == "partial" for result in results)
            else "complete"
        ),
        "policy_count": len(results),
        "items": [
            serialize_evaluation(result)
            for result in results
        ],
    }


def serialize_evaluation(evaluation: SecurityPolicyEvaluation) -> dict[str, Any]:
    return {
        "id": evaluation.pk,
        "policy_id": evaluation.policy_version.policy_id,
        "policy_name": evaluation.policy_version.policy.name,
        "policy_version": evaluation.policy_version.version,
        "asset_id": evaluation.asset_id,
        "scan_run_id": evaluation.scan_run_id,
        "input_sha256": evaluation.input_sha256,
        "outcome": evaluation.outcome,
        "execution_status": evaluation.execution_status,
        "summary": evaluation.summary,
        "violations": [
            {
                "rule_id": violation.rule_id,
                "outcome": violation.outcome,
                "state": violation.state,
                "evidence": violation.evidence,
                "exception_id": violation.exception_id,
            }
            for violation in evaluation.violations.order_by("rule_id")
        ],
        "created_at": evaluation.created_at,
    }


@transaction.atomic
def reevaluate_scan_batch(
    *, after_scan_run_id: int = 0, limit: int = 50,
) -> dict[str, Any]:
    """Reevaluate a bounded scan batch against the current policy and intelligence inputs."""
    if after_scan_run_id < 0 or not 1 <= limit <= 100:
        raise ValidationError({"limit": "Use a cursor >= 0 and a batch size from 1 to 100."})
    scans = list(
        ScanRun.objects.filter(
            status__in=[
                ScanRun.Status.SUCCEEDED,
                ScanRun.Status.PARTIAL,
                ScanRun.Status.FAILED,
            ],
            pk__gt=after_scan_run_id,
        )
        .select_related("asset", "asset__project")
        .order_by("pk")[:limit + 1]
    )
    has_more = len(scans) > limit
    batch = scans[:limit]
    outcomes: dict[str, int] = {}
    for scan in batch:
        result = evaluate_scan_policies(
            asset_id=scan.asset_id,
            scan_run_id=scan.pk,
            permission="read",
        )
        outcomes[result["outcome"]] = outcomes.get(result["outcome"], 0) + 1
    return {
        "processed": len(batch),
        "after_scan_run_id": batch[-1].pk if batch else after_scan_run_id,
        "has_more": has_more,
        "outcomes": outcomes,
    }


@transaction.atomic
def reevaluate_policy_batch(
    *,
    actor_id: int,
    policy_id: int,
    after_scan_run_id: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """Reevaluate a bounded, repeatable scan batch after policy or intelligence changes."""
    _lock_administrator(actor_id)
    if after_scan_run_id < 0 or not 1 <= limit <= 100:
        raise ValidationError({"limit": "Use a cursor >= 0 and a batch size from 1 to 100."})
    policy = SecurityPolicy.objects.select_for_update().get(pk=policy_id)
    if policy.scope == SecurityPolicy.Scope.GLOBAL:
        candidate_assets = Asset.objects.all()
    elif policy.scope == SecurityPolicy.Scope.TAG:
        candidate_assets = Asset.objects.filter(project__tags__security_policies=policy)
    else:
        project_ids = {policy.project_id} if policy.project_id is not None else set()
        frontier = set(project_ids)
        while frontier:
            children = set(
                Project.objects.filter(parent_id__in=frontier).values_list("pk", flat=True)
            ) - project_ids
            project_ids.update(children)
            frontier = children
        candidate_assets = Asset.objects.filter(project_id__in=project_ids)

    scans = list(
        ScanRun.objects.filter(
            asset_id__in=candidate_assets.values("pk"),
            status__in=[
                ScanRun.Status.SUCCEEDED,
                ScanRun.Status.PARTIAL,
                ScanRun.Status.FAILED,
            ],
            pk__gt=after_scan_run_id,
        )
        .select_related("asset", "asset__project")
        .order_by("pk")[:limit + 1]
    )
    has_more = len(scans) > limit
    batch = scans[:limit]
    outcomes: dict[str, int] = {}
    for scan in batch:
        result = evaluate_scan_policies(
            actor_id=actor_id,
            asset_id=scan.asset_id,
            scan_run_id=scan.pk,
            permission="operate",
        )
        outcomes[result["outcome"]] = outcomes.get(result["outcome"], 0) + 1
    return {
        "policy_id": policy.pk,
        "processed": len(batch),
        "after_scan_run_id": batch[-1].pk if batch else after_scan_run_id,
        "has_more": has_more,
        "outcomes": outcomes,
    }


@transaction.atomic
def create_policy_exception(
    *,
    actor_id: int,
    policy_version_id: int,
    rule_id: str,
    scope: str,
    reason: str,
    expires_at: datetime,
    project_id: int | None = None,
    asset_id: int | None = None,
    component_purl: str = "",
) -> SecurityPolicyException:
    _lock_administrator(actor_id)
    version = SecurityPolicyVersion.objects.select_for_update().get(pk=policy_version_id)
    if rule_id not in {rule["id"] for rule in version.rules["rules"]}:
        raise ValidationError({"rule_id": "The rule is not part of this policy version."})
    if expires_at <= timezone.now() or expires_at > timezone.now() + timedelta(days=1825):
        raise ValidationError({"expires_at": "Use a future expiration within five years."})
    reason = reason.strip()
    if not 8 <= len(reason) <= 2000:
        raise ValidationError({"reason": "Provide a reason of 8 to 2000 characters."})
    if scope == SecurityPolicyException.Scope.ASSET:
        if asset_id is None:
            raise ValidationError({"asset_id": "An asset is required for this exception scope."})
        asset = Asset.objects.select_for_update().get(pk=asset_id)
        project_id = None
        component_purl = ""
        if asset.project_id is None:
            raise ValidationError({"asset_id": "Exceptions require a project-scoped asset."})
    elif scope == SecurityPolicyException.Scope.COMPONENT:
        if project_id is None or not component_purl.strip():
            raise ValidationError({"component_purl": "A project and exact PURL are required."})
        Project.objects.get(pk=project_id)
        asset_id = None
        component_purl = component_purl.strip()
    elif scope == SecurityPolicyException.Scope.PROJECT:
        if project_id is None:
            raise ValidationError({"project_id": "A project is required."})
        Project.objects.get(pk=project_id)
        asset_id = None
        component_purl = ""
    else:
        raise ValidationError({"scope": "Unsupported exception scope."})
    exception = SecurityPolicyException(
        policy_version=version,
        rule_id=rule_id,
        scope=scope,
        project_id=project_id,
        asset_id=asset_id,
        component_purl=component_purl,
        reason=reason,
        created_by_id=actor_id,
        expires_at=expires_at,
    )
    exception.full_clean()
    exception.save()
    _audit_policy(actor_id, exception, ADDITION, "Security policy exception created (API)")
    return exception


@transaction.atomic
def revoke_policy_exception(*, actor_id: int, exception_id: int) -> SecurityPolicyException:
    _lock_administrator(actor_id)
    exception = SecurityPolicyException.objects.select_for_update().get(pk=exception_id)
    if exception.revoked_at is None:
        exception.revoked_at = timezone.now()
        exception.save(update_fields=["revoked_at"])
        _audit_policy(actor_id, exception, CHANGE, "Security policy exception revoked")
    return exception


def policy_exception_input(
    *, policy_version_id: int, rule_id: str, asset: Asset, component_purl: str,
    now: datetime,
) -> SecurityPolicyException | None:
    return _matching_exception(
        policy_version_id=policy_version_id,
        rule_id=rule_id,
        asset=asset,
        component_purl=component_purl,
        now=now,
    )
