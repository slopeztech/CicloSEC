"""Reevaluate persisted findings against synchronized intelligence."""

from __future__ import annotations

import hashlib
import math
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Exists, F, OuterRef, Prefetch, Q, QuerySet, Subquery
from django.utils import timezone
from packageurl import PackageURL
from rest_framework.exceptions import PermissionDenied as DRFPermissionDenied

from ciclosec.assets.access import project_isolation_enabled, visible_assets, visible_findings
from ciclosec.assets.services import scan_source_status_for_asset
from ciclosec.common.permissions import lock_project_operator
from ciclosec.common.settings_service import lock_mcp_permission
from ciclosec.findings.models import (
    Finding,
    FindingDecision,
    FindingDecisionEvent,
    FindingIdentity,
    PolicyViolationReview,
    PolicyViolationReviewEvent,
    RiskAssessment,
    SecurityPolicyViolation,
)
from ciclosec.intelligence.merging import MergeConflict, group_ids, lock_alias_roots, root_id
from ciclosec.intelligence.models import (
    AdvisoryRecord,
    IntelligenceSource,
    PrivateAdvisoryRevision,
    Vulnerability,
    VulnerabilityAlias,
)
from ciclosec.intelligence.providers import DISTRIBUTION_OSV_ECOSYSTEMS
from ciclosec.intelligence.versioning import compare_distribution_versions
from ciclosec.inventory.models import Component, ComponentOccurrence
from ciclosec.notifications.models import NotificationEvent, NotificationRoute
from ciclosec.notifications.services import record_event

RISK_POLICY_VERSION = "risk-v1"
MAX_CORRELATION_EVIDENCE = 50
MAX_REVIEW_EXPIRY = timedelta(days=1825)
_NUMERIC_VERSION = re.compile(r"^[vV]?([0-9]+(?:\.[0-9]+)*)(?:\+[A-Za-z0-9.-]+)?$")
_VERSION_CLAUSE = re.compile(r"^(<=|>=|==|!=|=|<|>)\s*(\S+)$")
_ECOSYSTEMS = {
    "alpine": "alpine",
    "arch": "arch",
    "cargo": "cargo",
    "composer": "composer",
    "crates.io": "cargo",
    "debian": "deb",
    "deb": "deb",
    "erlang": "hex",
    "gem": "gem",
    "go": "golang",
    "golang": "golang",
    "hex": "hex",
    "maven": "maven",
    "npm": "npm",
    "nuget": "nuget",
    "packagist": "composer",
    "pip": "pypi",
    "pypi": "pypi",
    "python": "pypi",
    "rubygems": "gem",
    "rust": "cargo",
    "swift": "swift",
    "swifturl": "swift",
    "ubuntu": "deb",
    "pub": "pub",
    "red hat": "rpm",
    "redhat": "rpm",
    "rpm": "rpm",
    "rhel": "rpm",
}


class CorrelationError(RuntimeError):
    """Persisted intelligence or finding data cannot be correlated safely."""


def discover_sbom_findings(*, batch_size: int = 500) -> int:
    """Create idempotent findings for SBOM occurrences matching active advisories."""
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError("Batch size must be a positive integer.")

    records = list(
        AdvisoryRecord.objects.filter(is_active=True)
        .exclude(vulnerability_id__isnull=True)
        .select_related("vulnerability")
        .order_by("pk")
    )
    component_index: dict[tuple[str, str], list[int]] = defaultdict(list)
    component_ecosystems: dict[int, str] = {}
    component_raw_ecosystems: dict[int, str] = {}
    component_names: dict[int, str] = {}
    component_purls: dict[int, str] = {}
    for component in Component.objects.only(
        "pk", "ecosystem", "name", "purl"
    ).iterator(chunk_size=2000):
        ecosystem = _canonical_ecosystem(component.ecosystem)
        if ecosystem:
            component_ecosystems[component.pk] = ecosystem
            component_raw_ecosystems[component.pk] = component.ecosystem
            component_names[component.pk] = component.name
            component_purls[component.pk] = component.purl or ""
            component_index[
                (ecosystem, _canonical_package_name(component.name, ecosystem))
            ].append(component.pk)

    scopes_by_component: dict[
        int, list[tuple[AdvisoryRecord, str, str, Mapping[str, Any]]]
    ] = defaultdict(list)
    for record in records:
        scopes, _unknown_scopes = _package_scopes([record])
        for scoped_record, ecosystem, package_name, scope in scopes:
            canonical_ecosystem = _canonical_ecosystem(ecosystem)
            if not canonical_ecosystem:
                continue
            component_ids = component_index.get(
                (
                    canonical_ecosystem,
                    _canonical_package_name(package_name, canonical_ecosystem),
                ),
                [],
            )
            if record.provider in DISTRIBUTION_OSV_ECOSYSTEMS:
                distribution_ecosystems: dict[str, str] = {
                    AdvisoryRecord.Provider.DEBIAN_OSV: "deb",
                    AdvisoryRecord.Provider.UBUNTU_OSV: "deb",
                    AdvisoryRecord.Provider.REDHAT_OSV: "rpm",
                    AdvisoryRecord.Provider.ALPINE_OSV: "apk",
                }
                expected_ecosystem = distribution_ecosystems[record.provider]
                component_ids = [
                    component_id
                    for component_id in component_ids
                    if component_ecosystems.get(component_id) == expected_ecosystem
                ]
            for component_id in component_ids:
                if (
                    record.provider in DISTRIBUTION_OSV_ECOSYSTEMS
                    or _distribution_context(ecosystem) is not None
                ) and _distribution_package_identity_matches(
                    component_raw_ecosystems[component_id],
                    component_names[component_id],
                    component_purls[component_id],
                    ecosystem,
                    package_name,
                ) is not True:
                    continue
                scopes_by_component[component_id].append(
                    (scoped_record, ecosystem, package_name, scope)
                )

    if not scopes_by_component:
        return 0

    root_ids = {
        root_id(record.vulnerability)
        for record in records
        if record.vulnerability_id is not None
    }
    vulnerabilities = Vulnerability.objects.in_bulk(root_ids)
    created = 0
    occurrences = (
        ComponentOccurrence.objects.filter(component_id__in=scopes_by_component)
        .select_related("component", "sbom_document__scan_run__asset")
        .order_by("pk")
    )
    for occurrence in occurrences.iterator(chunk_size=batch_size):
        candidates: dict[int, set[str]] = defaultdict(set)
        for record, advisory_ecosystem, advisory_name, scope in scopes_by_component[
            occurrence.component_id
        ]:
            if _package_identity_matches(
                occurrence.component.ecosystem,
                occurrence.component.name,
                advisory_ecosystem,
                advisory_name,
            ) is not True:
                continue
            version_result, _confidence = _scope_version_result(
                record, occurrence.version, scope
            )
            if version_result is False:
                continue
            if record.vulnerability_id is not None:
                candidates[root_id(record.vulnerability)].add(record.external_id)

        scan = occurrence.sbom_document.scan_run
        for vulnerability_id, advisory_ids in candidates.items():
            vulnerability = vulnerabilities.get(vulnerability_id)
            if vulnerability is None:
                raise CorrelationError("Advisory references an unavailable vulnerability")
            if Finding.objects.filter(
                component_occurrence=occurrence,
                vulnerability_id__in=group_ids(vulnerability),
            ).exists():
                continue
            fingerprint = hashlib.sha256(
                f"continuous:{occurrence.pk}:{vulnerability_id}".encode()
            ).hexdigest()
            with transaction.atomic():
                finding, was_created = Finding.objects.get_or_create(
                    scan_run=scan,
                    fingerprint=fingerprint,
                    defaults={
                        "asset_id": scan.asset_id,
                        "component_occurrence": occurrence,
                        "vulnerability": vulnerability,
                        "source": Finding.Source.CONTINUOUS_INTELLIGENCE,
                        "kind": Finding.Kind.VULNERABILITY,
                        "external_id": vulnerability.canonical_id,
                        "package_name": occurrence.component.name,
                        "package_version": occurrence.version,
                        "title": (vulnerability.description or vulnerability.canonical_id)[:1024],
                        "evidence": {
                            "detection": {
                                "method": "continuous_sbom",
                                "advisory_ids": sorted(advisory_ids),
                            }
                        }
                    },
                )
                identity = ensure_finding_identity(finding)
                project_id = scan.asset.project_id
                if was_created and project_id is not None:
                    record_event(
                        event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
                        dedupe_key=(
                            f"new-vulnerability:{identity.pk}"
                            if identity is not None
                            else f"new-finding:{finding.pk}"
                        ),
                        project_id=project_id,
                        severity=NotificationEvent.Severity.INFORMATIONAL,
                        payload={
                            "finding_id": finding.pk,
                            "asset_id": scan.asset_id,
                            "scan_run_id": scan.pk,
                            "vulnerability_id": vulnerability.canonical_id,
                        },
                    )
            created += int(was_created)
    return created


def _numeric_version(value: str) -> tuple[int, ...] | None:
    match = _NUMERIC_VERSION.fullmatch(value.strip())
    if match is None:
        return None
    parts = tuple(int(part) for part in match.group(1).split("."))
    while len(parts) > 1 and parts[-1] == 0:
        parts = parts[:-1]
    return parts


def _compare_versions(left: str, right: str) -> int | None:
    left_parts = _numeric_version(left)
    right_parts = _numeric_version(right)
    if left_parts is None or right_parts is None:
        return None
    width = max(len(left_parts), len(right_parts))
    left_parts += (0,) * (width - len(left_parts))
    right_parts += (0,) * (width - len(right_parts))
    return (left_parts > right_parts) - (left_parts < right_parts)


def _evaluate_specifier(version: str, expression: str) -> bool | None:
    clauses = expression.split(",")
    if not clauses or any(not clause.strip() for clause in clauses):
        return None
    for clause in clauses:
        match = _VERSION_CLAUSE.fullmatch(clause.strip())
        if match is None:
            return None
        operator, boundary = match.groups()
        comparison = _compare_versions(version, boundary)
        if comparison is None:
            return None
        matches = {
            "<": comparison < 0,
            "<=": comparison <= 0,
            "=": comparison == 0,
            "==": comparison == 0,
            "!=": comparison != 0,
            ">": comparison > 0,
            ">=": comparison >= 0,
        }[operator]
        if not matches:
            return False
    return True


def _evaluate_osv_range(
    version: str,
    affected_range: Mapping[str, Any],
    *,
    ecosystem: str | None = None,
) -> bool | None:
    range_type = affected_range.get("type")
    events = affected_range.get("events")
    if not isinstance(events, list) or not events:
        return None
    if range_type == "SEMVER":
        if _numeric_version(version) is None:
            return None

        def compare(left: str, right: str) -> int | None:
            return _compare_versions(left, right)

    elif range_type == "ECOSYSTEM" and ecosystem:

        def compare(left: str, right: str) -> int | None:
            return compare_distribution_versions(ecosystem, left, right)

    else:
        return None

    interval_open = False
    lower_bound: str | None = None
    saw_interval = False
    for event in events:
        if not isinstance(event, dict):
            return None
        event_keys = [
            key for key in ("introduced", "fixed", "last_affected", "limit") if key in event
        ]
        if len(event_keys) != 1:
            return None
        event_name = event_keys[0]
        event_version = event[event_name]
        if not isinstance(event_version, str):
            return None
        if event_name == "introduced":
            if interval_open:
                return None
            interval_open = True
            saw_interval = True
            lower_bound = None if event_version == "0" else event_version
            if event_version != "0" and compare(event_version, event_version) is None:
                return None
            continue
        if event_name == "limit" or not interval_open:
            return None
        if compare(event_version, event_version) is None:
            return None
        lower_comparison = compare(version, lower_bound) if lower_bound is not None else 0
        upper_comparison = compare(version, event_version)
        if lower_comparison is None or upper_comparison is None:
            return None
        lower_matches = lower_comparison >= 0
        inclusive_upper = event_name == "last_affected"
        upper_matches = upper_comparison <= 0 if inclusive_upper else upper_comparison < 0
        if lower_matches and upper_matches:
            return True
        interval_open = False
        lower_bound = None

    if interval_open:
        lower_comparison = compare(version, lower_bound) if lower_bound is not None else 0
        return None if lower_comparison is None else lower_comparison >= 0
    return False if saw_interval else None


def _evaluate_osv_affected(
    version: str,
    affected: Mapping[str, Any],
    *,
    ecosystem: str | None = None,
) -> tuple[bool | None, str]:
    versions = affected.get("versions", [])
    ranges = affected.get("ranges", [])
    if not isinstance(versions, list) or not isinstance(ranges, list):
        return None, Finding.Confidence.LOW
    if any(not isinstance(item, str) for item in versions):
        return None, Finding.Confidence.LOW
    if version in versions:
        return True, Finding.Confidence.HIGH

    range_results: list[bool | None] = []
    for item in ranges:
        if not isinstance(item, dict):
            range_results.append(None)
            continue
        range_results.append(_evaluate_osv_range(version, item, ecosystem=ecosystem))
    if any(result is True for result in range_results):
        return True, Finding.Confidence.MEDIUM
    if range_results and all(result is False for result in range_results):
        return False, Finding.Confidence.MEDIUM
    if versions and not ranges:
        return False, Finding.Confidence.HIGH
    return None, Finding.Confidence.LOW


def _canonical_ecosystem(value: str) -> str:
    normalized = value.strip().casefold().partition(":")[0].strip()
    return _ECOSYSTEMS.get(normalized, "")


def _canonical_package_name(value: str, ecosystem: str) -> str:
    normalized = value.strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", normalized).casefold()
    return normalized.casefold()


def _package_identity_matches(
    finding_ecosystem: str,
    finding_name: str,
    advisory_ecosystem: str,
    advisory_name: str,
) -> bool | None:
    local_ecosystem = _canonical_ecosystem(finding_ecosystem)
    source_ecosystem = _canonical_ecosystem(advisory_ecosystem)
    if not local_ecosystem or not source_ecosystem:
        return None
    if local_ecosystem != source_ecosystem:
        return False
    return _canonical_package_name(
        finding_name,
        local_ecosystem,
    ) == _canonical_package_name(advisory_name, source_ecosystem)


def _distribution_context(value: str) -> tuple[str, str | None] | None:
    normalized = value.strip().casefold().replace("_", "-")
    prefixes = (
        ("red hat", "redhat"),
        ("red-hat", "redhat"),
        ("redhat", "redhat"),
        ("rhel", "redhat"),
        ("debian", "debian"),
        ("ubuntu", "ubuntu"),
        ("alpine", "alpine"),
    )
    for prefix, family in prefixes:
        if normalized == prefix:
            return family, None
        if normalized.startswith(prefix + ":") or normalized.startswith(prefix + "-"):
            release = normalized[len(prefix) + 1 :]
            return family, release or None
    return None


def _distribution_package_identity_matches(
    local_ecosystem: str,
    local_name: str,
    local_purl: str,
    advisory_ecosystem: str,
    advisory_name: str,
) -> bool | None:
    source_context = _distribution_context(advisory_ecosystem)
    if source_context is None:
        return _package_identity_matches(
            local_ecosystem,
            local_name,
            advisory_ecosystem,
            advisory_name,
        )

    local_context = _distribution_context(local_ecosystem)
    purl_type = ""
    if local_purl:
        try:
            package_url = PackageURL.from_string(local_purl)
        except ValueError:
            return None
        purl_type = package_url.type.casefold()
        qualifiers = package_url.qualifiers or {}
        distro = qualifiers.get("distro")
        if isinstance(distro, str):
            local_context = _distribution_context(distro)
        if local_context is None and package_url.namespace:
            local_context = _distribution_context(package_url.namespace)

    source_family, source_release = source_context
    if source_family in {"debian", "ubuntu"}:
        expected_purl_type = "deb"
    elif source_family == "redhat":
        expected_purl_type = "rpm"
    else:
        expected_purl_type = "apk"
    if purl_type and purl_type != expected_purl_type:
        return None
    if local_context is None:
        return None
    local_family, local_release = local_context
    if local_family != source_family:
        return False
    if source_release is None or local_release is None:
        return None
    if source_release != local_release:
        if (
            source_family == "redhat"
            and source_release.split(".", 1)[0] == local_release.split(".", 1)[0]
        ):
            pass
        else:
            return False
    return local_name.strip().casefold() == advisory_name.strip().casefold()


def _finding_package_url(finding: Finding) -> str:
    if finding.component_occurrence is not None:
        return finding.component_occurrence.component.purl or ""
    evidence = finding.evidence
    if isinstance(evidence, dict):
        package_url = evidence.get("package_url")
        if isinstance(package_url, str):
            return package_url
    return ""


def _finding_package(finding: Finding) -> tuple[str, str, str]:
    if finding.component_occurrence is not None:
        occurrence = finding.component_occurrence
        return (
            occurrence.component.ecosystem,
            occurrence.component.name,
            occurrence.version,
        )
    evidence = finding.evidence
    if not isinstance(evidence, dict):
        raise CorrelationError("Finding evidence is not a JSON object")
    ecosystem = evidence.get("ecosystem", "")
    package_url = evidence.get("package_url")
    if not isinstance(ecosystem, str):
        ecosystem = ""
    if not ecosystem and isinstance(package_url, str) and package_url:
        try:
            ecosystem = PackageURL.from_string(package_url).type
        except ValueError:
            ecosystem = ""
    return ecosystem, finding.package_name, ""


def _resolve_finding_vulnerability(finding: Finding) -> Vulnerability | None:
    if finding.vulnerability_id is not None:
        return finding.vulnerability
    evidence = finding.evidence
    if not isinstance(evidence, dict):
        raise CorrelationError("Finding evidence is not a JSON object")
    identifiers = {finding.external_id} if finding.external_id else set()
    aliases = evidence.get("aliases", [])
    if aliases is not None:
        if not isinstance(aliases, list) or any(not isinstance(item, str) for item in aliases):
            raise CorrelationError("Finding aliases are invalid")
        identifiers.update(item for item in aliases if item)
    if not identifiers:
        return None
    matches = list(
        VulnerabilityAlias.objects.filter(identifier__in=identifiers).select_related(
            "vulnerability"
        )
    )
    try:
        lock_alias_roots(matches)
    except MergeConflict as error:
        raise CorrelationError(str(error)) from error
    vulnerability_ids = {root_id(item.vulnerability) for item in matches}
    if len(vulnerability_ids) > 1:
        raise CorrelationError("Finding identifiers map to conflicting vulnerabilities")
    return matches[0].vulnerability if matches else None


def _package_scopes(
    records: list[AdvisoryRecord],
) -> tuple[list[tuple[AdvisoryRecord, str, str, Mapping[str, Any]]], set[int]]:
    scopes: list[tuple[AdvisoryRecord, str, str, Mapping[str, Any]]] = []
    unknown_scope_records: set[int] = set()

    def mark_unknown_scope(record: AdvisoryRecord) -> None:
        if record.pk is not None:
            unknown_scope_records.add(record.pk)

    for record in records:
        raw_record = record.raw_record
        if not isinstance(raw_record, dict):
            raise CorrelationError("Advisory record payload is not a JSON object")
        if (
            record.provider == AdvisoryRecord.Provider.OSV
            or record.provider in DISTRIBUTION_OSV_ECOSYSTEMS
        ):
            affected_items = raw_record.get("affected")
            if not isinstance(affected_items, list):
                mark_unknown_scope(record)
                continue
            for affected in affected_items:
                if not isinstance(affected, dict):
                    mark_unknown_scope(record)
                    continue
                package = affected.get("package")
                if not isinstance(package, dict):
                    mark_unknown_scope(record)
                    continue
                ecosystem = package.get("ecosystem")
                name = package.get("name")
                if (
                    not isinstance(ecosystem, str)
                    or not ecosystem
                    or not isinstance(name, str)
                    or not name
                ):
                    mark_unknown_scope(record)
                    continue
                scopes.append((record, ecosystem, name, affected))
        elif record.provider == AdvisoryRecord.Provider.GITHUB:
            vulnerabilities = raw_record.get("vulnerabilities")
            if not isinstance(vulnerabilities, list):
                mark_unknown_scope(record)
                continue
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    mark_unknown_scope(record)
                    continue
                package = vulnerability.get("package")
                if not isinstance(package, dict):
                    mark_unknown_scope(record)
                    continue
                ecosystem = package.get("ecosystem")
                name = package.get("name")
                if (
                    not isinstance(ecosystem, str)
                    or not ecosystem
                    or not isinstance(name, str)
                    or not name
                ):
                    mark_unknown_scope(record)
                    continue
                scopes.append((record, ecosystem, name, vulnerability))
    return scopes, unknown_scope_records


def _scope_version_result(
    record: AdvisoryRecord,
    version: str,
    scope: Mapping[str, Any],
) -> tuple[bool | None, str]:
    if not version:
        return None, Finding.Confidence.LOW
    if (
        record.provider == AdvisoryRecord.Provider.OSV
        or record.provider in DISTRIBUTION_OSV_ECOSYSTEMS
    ):
        package = scope.get("package")
        ecosystem = package.get("ecosystem") if isinstance(package, dict) else None
        if not isinstance(ecosystem, str) or not ecosystem:
            ecosystem = DISTRIBUTION_OSV_ECOSYSTEMS.get(record.provider)
        return _evaluate_osv_affected(
            version,
            scope,
            ecosystem=ecosystem if isinstance(ecosystem, str) else None,
        )
    expression = scope.get("vulnerable_version_range")
    if not isinstance(expression, str) or not expression:
        return None, Finding.Confidence.LOW
    result = _evaluate_specifier(version, expression)
    return result, Finding.Confidence.MEDIUM if result is not None else Finding.Confidence.LOW


def _private_advisory_results(
    finding: Finding,
    revisions: list[PrivateAdvisoryRevision],
) -> tuple[list[tuple[bool | None, str]], list[dict[str, Any]], bool]:
    if not revisions:
        return [], [], False
    local_ecosystem, local_name, local_version = _finding_package(finding)
    if not local_name or not _canonical_ecosystem(local_ecosystem):
        return (
            [(None, Finding.Confidence.LOW)],
            [
                {
                    "provider": "private_project",
                    "advisory_id": revision.advisory.advisory_id,
                    "package": revision.package_name,
                    "ecosystem": revision.ecosystem,
                    "package_matches": None,
                    "version_result": None,
                    "scope_incomplete": not revision.affected_scope_complete,
                }
                for revision in revisions[:MAX_CORRELATION_EVIDENCE]
            ],
            True,
        )

    results: list[tuple[bool | None, str]] = []
    evidence: list[dict[str, Any]] = []
    unresolved_identity = False
    for revision in revisions:
        package_matches = _package_identity_matches(
            local_ecosystem,
            local_name,
            revision.ecosystem,
            revision.package_name,
        )
        version_result: bool | None = None
        confidence = Finding.Confidence.LOW
        if package_matches is None:
            unresolved_identity = True
        elif package_matches:
            versions = revision.affected_versions
            if not isinstance(versions, list) or any(
                not isinstance(version, str) for version in versions
            ):
                unresolved_identity = True
            elif local_version and local_version in versions:
                version_result = True
                confidence = Finding.Confidence.HIGH
            elif local_version and revision.affected_scope_complete and versions:
                version_result = False
                confidence = Finding.Confidence.HIGH
            else:
                unresolved_identity = True
            results.append((version_result, confidence))
        if len(evidence) < MAX_CORRELATION_EVIDENCE:
            evidence.append(
                {
                    "provider": "private_project",
                    "advisory_id": revision.advisory.advisory_id,
                    "package": revision.package_name,
                    "ecosystem": revision.ecosystem,
                    "package_matches": package_matches,
                    "version_result": version_result,
                    "scope_incomplete": not revision.affected_scope_complete,
                }
            )
    return results, evidence, unresolved_identity


def _evaluate_applicability(
    finding: Finding,
    records: list[AdvisoryRecord],
    source_statuses: Mapping[str, str],
    private_revisions: list[PrivateAdvisoryRevision] | None = None,
) -> tuple[str, str, list[dict[str, Any]]]:
    if finding.kind in {
        Finding.Kind.SECRET,
        Finding.Kind.CODE_QUALITY,
        Finding.Kind.CODE_SECURITY,
    }:
        return (
            Finding.AffectedStatus.NOT_APPLICABLE,
            Finding.Confidence.HIGH,
            [],
        )
    if finding.vulnerability is None:
        return (
            Finding.AffectedStatus.PENDING_VERIFICATION,
            Finding.Confidence.UNKNOWN,
            [],
        )

    scopes, unknown_scope_records = _package_scopes(records)
    unknown_scope = bool(unknown_scope_records)
    private_results, private_evidence, unresolved_private = _private_advisory_results(
        finding,
        private_revisions or [],
    )
    incomplete_scope_evidence = [
        {
            "provider": record.provider,
            "advisory_id": record.external_id,
            "source_status": source_statuses.get(
                record.provider,
                IntelligenceSource.Status.UNKNOWN,
            ),
            "package": "",
            "ecosystem": "",
            "package_matches": None,
            "version_result": None,
            "scope_incomplete": True,
        }
        for record in records
        if record.pk in unknown_scope_records
    ][:MAX_CORRELATION_EVIDENCE]
    if not scopes and not private_results:
        status = (
            Finding.AffectedStatus.POTENTIAL
            if unknown_scope or unresolved_private
            else Finding.AffectedStatus.PENDING_VERIFICATION
        )
        confidence = (
            Finding.Confidence.LOW
            if unknown_scope or unresolved_private
            else Finding.Confidence.UNKNOWN
        )
        return status, confidence, [*incomplete_scope_evidence, *private_evidence]

    local_ecosystem, local_name, local_version = _finding_package(finding)
    local_purl = _finding_package_url(finding)
    if not local_name or not _canonical_ecosystem(local_ecosystem):
        return (
            Finding.AffectedStatus.POTENTIAL,
            Finding.Confidence.LOW,
            incomplete_scope_evidence,
        )

    matched_results: list[tuple[bool | None, str]] = []
    evidence = [*incomplete_scope_evidence, *private_evidence]
    matched_results = list(private_results)
    unresolved_identity = unknown_scope or unresolved_private
    for record, ecosystem, package_name, scope in scopes:
        if (
            record.provider in DISTRIBUTION_OSV_ECOSYSTEMS
            or _distribution_context(local_ecosystem) is not None
            or _distribution_context(ecosystem) is not None
        ):
            if (
                record.provider in DISTRIBUTION_OSV_ECOSYSTEMS
                and _distribution_context(ecosystem) is None
            ):
                identity_matches = None
            else:
                identity_matches = _distribution_package_identity_matches(
                    local_ecosystem,
                    local_name,
                    local_purl,
                    ecosystem,
                    package_name,
                )
        else:
            identity_matches = _package_identity_matches(
                local_ecosystem,
                local_name,
                ecosystem,
                package_name,
            )
        version_result: bool | None = None
        version_confidence: str = Finding.Confidence.LOW
        if identity_matches is True:
            version_result, version_confidence = _scope_version_result(
                record,
                local_version,
                scope,
            )
            matched_results.append((version_result, version_confidence))
        elif identity_matches is None:
            unresolved_identity = True
        if len(evidence) < MAX_CORRELATION_EVIDENCE:
            evidence.append(
                {
                    "provider": record.provider,
                    "advisory_id": record.external_id,
                    "source_status": source_statuses.get(
                        record.provider,
                        IntelligenceSource.Status.UNKNOWN,
                    ),
                    "package": package_name,
                    "ecosystem": ecosystem,
                    "package_matches": identity_matches,
                    "version_result": version_result,
                    "scope_incomplete": record.pk in unknown_scope_records,
                }
            )

    if matched_results:
        if any(result is True for result, _ in matched_results):
            confidence = (
                Finding.Confidence.HIGH
                if any(
                    result is True and level == Finding.Confidence.HIGH
                    for result, level in matched_results
                )
                else Finding.Confidence.MEDIUM
            )
            return Finding.AffectedStatus.CONFIRMED, confidence, evidence
        if any(result is None for result, _ in matched_results):
            return Finding.AffectedStatus.POTENTIAL, Finding.Confidence.LOW, evidence
        if unresolved_identity:
            return Finding.AffectedStatus.POTENTIAL, Finding.Confidence.LOW, evidence
        confidence = (
            Finding.Confidence.HIGH
            if all(level == Finding.Confidence.HIGH for _, level in matched_results)
            else Finding.Confidence.MEDIUM
        )
        return Finding.AffectedStatus.NOT_AFFECTED, confidence, evidence
    if unresolved_identity:
        return Finding.AffectedStatus.POTENTIAL, Finding.Confidence.LOW, evidence
    return Finding.AffectedStatus.NOT_APPLICABLE, Finding.Confidence.HIGH, evidence


def _validated_score(value: Any, *, signal_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CorrelationError(f"{signal_name} score is invalid")
    score = float(value)
    if not math.isfinite(score) or not 0 <= score <= 10:
        raise CorrelationError(f"{signal_name} score is outside the valid range")
    return score


def _cvss_scores(record: AdvisoryRecord) -> list[float]:
    raw_record = record.raw_record
    if not isinstance(raw_record, dict):
        raise CorrelationError("Advisory record payload is not a JSON object")
    if record.provider == AdvisoryRecord.Provider.NVD:
        metrics = raw_record.get("metrics", {})
        if not isinstance(metrics, dict):
            raise CorrelationError("NVD CVSS metrics are invalid")
        scores: list[float] = []
        for entries in metrics.values():
            if not isinstance(entries, list):
                raise CorrelationError("NVD CVSS metric list is invalid")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise CorrelationError("NVD CVSS metric is invalid")
                cvss_data = entry.get("cvssData")
                if not isinstance(cvss_data, dict):
                    raise CorrelationError("NVD CVSS data is invalid")
                score = cvss_data.get("baseScore")
                if score is not None:
                    scores.append(_validated_score(score, signal_name="NVD CVSS"))
        return scores
    if record.provider == AdvisoryRecord.Provider.GITHUB:
        metrics = raw_record.get("cvss_severities", {})
        if not isinstance(metrics, dict):
            raise CorrelationError("GitHub CVSS metrics are invalid")
        scores = []
        for metric in metrics.values():
            if not isinstance(metric, dict):
                raise CorrelationError("GitHub CVSS metric is invalid")
            score = metric.get("score")
            if score is not None:
                scores.append(_validated_score(score, signal_name="GitHub CVSS"))
        return scores
    return []


def _risk_assessment(
    finding: Finding,
    records: list[AdvisoryRecord],
    affected_status: str,
    source_statuses: Mapping[str, str],
) -> dict[str, Any]:
    source_freshness = {
        provider: source_statuses.get(provider, IntelligenceSource.Status.UNKNOWN)
        for provider in AdvisoryRecord.Provider.values
    }
    freshness_note = (
        "Source freshness: "
        + ", ".join(f"{provider}={status}" for provider, status in sorted(source_freshness.items()))
        + "."
    )
    signals: list[dict[str, Any]] = []
    cvss_records = [(record, score) for record in records for score in _cvss_scores(record)]
    if cvss_records:
        record, cvss_score = max(cvss_records, key=lambda item: item[1])
        signals.append(
            {
                "name": "cvss",
                "value": cvss_score,
                "points": round(cvss_score * 4, 2),
                "provider": record.provider,
                "advisory_id": record.external_id,
                "source_status": source_statuses.get(
                    record.provider,
                    IntelligenceSource.Status.UNKNOWN,
                ),
            }
        )

    epss_records = [record for record in records if record.provider == AdvisoryRecord.Provider.EPSS]
    for record in epss_records:
        score = record.raw_record.get("epss")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise CorrelationError("EPSS probability is invalid")
        score = float(score)
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise CorrelationError("EPSS probability is outside the valid range")
        signals.append(
            {
                "name": "epss",
                "value": score,
                "points": round(score * 20, 2),
                "provider": record.provider,
                "advisory_id": record.external_id,
                "source_status": source_statuses.get(
                    record.provider,
                    IntelligenceSource.Status.UNKNOWN,
                ),
            }
        )

    kev_records = [
        record for record in records if record.provider == AdvisoryRecord.Provider.CISA_KEV
    ]
    if kev_records:
        record = kev_records[0]
        signals.append(
            {
                "name": "kev",
                "value": True,
                "points": 25,
                "provider": record.provider,
                "advisory_id": record.external_id,
                "source_status": source_statuses.get(
                    record.provider,
                    IntelligenceSource.Status.UNKNOWN,
                ),
            }
        )

    context: dict[str, Any] = {
        "exposure": finding.asset.exposure,
        "environment": finding.asset.environment,
        "points": 0,
    }
    if affected_status in {
        Finding.AffectedStatus.NOT_AFFECTED,
        Finding.AffectedStatus.NOT_APPLICABLE,
    }:
        return {
            "score": None,
            "level": RiskAssessment.Level.UNKNOWN,
            "policy_version": RISK_POLICY_VERSION,
            "factors": {
                "signals": signals,
                "context": context,
                "source_freshness": source_freshness,
            },
            "explanation": (
                "No priority score is assigned because the component is not affected "
                f"or the advisory does not apply to it. {freshness_note}"
            ),
        }
    if not signals:
        return {
            "score": None,
            "level": RiskAssessment.Level.UNKNOWN,
            "policy_version": RISK_POLICY_VERSION,
            "factors": {
                "signals": [],
                "context": context,
                "source_freshness": source_freshness,
            },
            "explanation": (
                f"No CVSS, EPSS, or KEV signal is available; priority is unknown. {freshness_note}"
            ),
        }

    context_points = 0
    if finding.asset.exposure == "internet_facing":
        context_points += 10
    if finding.asset.environment == "production":
        context_points += 5
    context["points"] = context_points
    score = min(100, round(sum(signal["points"] for signal in signals) + context_points))
    if score >= 80:
        level = RiskAssessment.Level.CRITICAL
    elif score >= 60:
        level = RiskAssessment.Level.HIGH
    elif score >= 35:
        level = RiskAssessment.Level.MEDIUM
    elif score >= 15:
        level = RiskAssessment.Level.LOW
    else:
        level = RiskAssessment.Level.INFORMATIONAL

    descriptions = [
        f"{signal['name'].upper()} {signal['value']} contributes {signal['points']} points"
        for signal in signals
    ]
    if context_points:
        descriptions.append(f"asset context contributes {context_points} points")
    if affected_status != Finding.AffectedStatus.CONFIRMED:
        descriptions.append("applicability is not confirmed, so priority is provisional")
    stale_sources = sorted(
        {
            signal["provider"]
            for signal in signals
            if signal["source_status"] != IntelligenceSource.Status.CURRENT
        }
    )
    if stale_sources:
        descriptions.append("signal source status is not current for " + ", ".join(stale_sources))
    descriptions.append(freshness_note.rstrip("."))
    return {
        "score": score,
        "level": level,
        "policy_version": RISK_POLICY_VERSION,
        "factors": {
            "signals": signals,
            "context": context,
            "source_freshness": source_freshness,
        },
        "explanation": "; ".join(descriptions) + ".",
    }


class FindingDecisionError(RuntimeError):
    """A human finding decision is invalid or unsafe."""


@transaction.atomic
def ensure_finding_identity(finding: Finding) -> FindingIdentity | None:
    """Attach the exact project/CVE/PURL identity used for review inheritance."""
    if (
        finding.kind != Finding.Kind.VULNERABILITY
        or finding.asset.project_id is None
        or finding.vulnerability_id is None
    ):
        return None
    component_purl = ""
    occurrence = finding.component_occurrence
    if occurrence is not None and occurrence.component.purl is not None:
        component_purl = occurrence.component.purl
    elif isinstance(finding.evidence, dict):
        package_url = finding.evidence.get("package_url")
        if isinstance(package_url, str):
            component_purl = package_url
    if not component_purl:
        return None

    vulnerability = finding.vulnerability
    if vulnerability is None:
        return None
    canonical_vulnerability = Vulnerability.objects.get(pk=root_id(vulnerability))
    digest = hashlib.sha256(
        f"{canonical_vulnerability.canonical_id}\0{component_purl}".encode()
    ).hexdigest()
    identity, _created = FindingIdentity.objects.get_or_create(
        project_id=finding.asset.project_id,
        identity_sha256=digest,
        defaults={
            "canonical_vulnerability_id": canonical_vulnerability.canonical_id,
            "component_purl": component_purl,
        },
    )
    if (
        identity.canonical_vulnerability_id != canonical_vulnerability.canonical_id
        or identity.component_purl != component_purl
    ):
        raise CorrelationError("Finding identity digest collision.")
    if finding.identity_id != identity.pk:
        Finding.objects.filter(pk=finding.pk).update(identity=identity)
        finding.identity = identity
    return identity


def effective_finding_decision(finding: Finding) -> FindingDecision | None:
    """Resolve the latest review for this finding's exact project-scoped identity."""
    if finding.identity_id is None:
        return getattr(finding, "decision", None)
    identity = getattr(finding, "identity", None)
    cached = getattr(identity, "prefetched_decisions", None)
    if cached is not None:
        return cached[0] if cached else None
    return (
        FindingDecision.objects.filter(identity_id=finding.identity_id)
        .select_related("assignee", "decided_by")
        .order_by("-updated_at", "-pk")
        .first()
    )


def serialize_finding_decision(
    decision: FindingDecision, *, finding_id: int,
) -> dict[str, Any]:
    is_expired = decision.expires_at is not None and decision.expires_at <= timezone.now()
    return {
        "status": decision.status,
        "effective_status": (
            FindingDecision.Status.OPEN if is_expired else decision.status
        ),
        "assignee_id": decision.assignee_id,
        "decided_by_id": decision.decided_by_id,
        "reason": decision.reason,
        "justification_type": decision.justification_type,
        "comment": decision.comment,
        "expires_at": decision.expires_at,
        "is_expired": is_expired,
        "is_inherited": decision.finding_id != finding_id,
        "identity_id": decision.identity_id,
        "updated_at": decision.updated_at,
    }


@transaction.atomic
def review_finding(
    *,
    finding_id: int,
    status: str,
    reason: str,
    actor: Any,
    assignee: Any | None = None,
    justification_type: str = FindingDecision.JustificationType.OTHER,
    comment: str = "",
    expires_at: datetime | None = None,
    require_staff: bool = False,
    require_mcp_permission: bool = False,
) -> FindingDecision:
    """Record a human review without changing technical affected status or risk."""
    if status not in FindingDecision.Status.values:
        raise FindingDecisionError("Unsupported human review status")
    reason = reason.strip()
    if not reason:
        raise FindingDecisionError("A reason is required")
    if status == FindingDecision.Status.ASSIGNED and assignee is None:
        raise FindingDecisionError("An assignee is required")
    if justification_type not in FindingDecision.JustificationType.values:
        raise FindingDecisionError("Unsupported human review justification")
    comment = comment.strip()
    if len(comment) > 4000:
        raise FindingDecisionError("Human review comment is too long")
    if expires_at is not None and (
        expires_at <= timezone.now()
        or expires_at > timezone.now() + MAX_REVIEW_EXPIRY
    ):
        raise FindingDecisionError("Review expiration must be within five years")

    if not actor.is_authenticated or actor.pk is None:
        raise PermissionDenied("An active operator is required.")
    if require_mcp_permission:
        lock_mcp_permission("allow_finding_decisions")
    asset_id = Finding.objects.values_list("asset_id", flat=True).filter(pk=finding_id).first()
    if asset_id is None:
        raise FindingDecisionError("Finding not found")
    try:
        lock_project_operator(actor, asset_id)
    except DRFPermissionDenied as error:
        raise PermissionDenied("An active operator is required.") from error
    role = Q(is_active=True)
    if require_staff or require_mcp_permission:
        role &= Q(is_staff=True)
    elif not project_isolation_enabled():
        role &= Q(is_staff=True) | Q(is_superuser=True)
    authorized_actor = (
        get_user_model()
        .objects.select_for_update()
        .filter(role, pk=actor.pk)
        .first()
    )
    if authorized_actor is None:
        raise PermissionDenied("An active operator is required.")
    finding = Finding.objects.select_for_update().filter(pk=finding_id).first()
    if finding is None:
        raise FindingDecisionError("Finding not found")
    identity = ensure_finding_identity(finding)
    if identity is not None:
        identity = FindingIdentity.objects.select_for_update().get(pk=identity.pk)
    previous_decision = (
        FindingDecision.objects.filter(identity=identity)
        .order_by("-updated_at", "-pk")
        .first()
        if identity is not None
        else FindingDecision.objects.filter(finding=finding).first()
    )
    previous_is_active = previous_decision is not None and (
        previous_decision.expires_at is None
        or previous_decision.expires_at > timezone.now()
    )
    if (
        status == FindingDecision.Status.OPEN
        and previous_is_active
        and previous_decision is not None
        and previous_decision.status != FindingDecision.Status.OPEN
    ):
        event_type = FindingDecisionEvent.EventType.REVOCATION
    elif status in {
        FindingDecision.Status.ACCEPTED_RISK,
        FindingDecision.Status.FALSE_POSITIVE,
        FindingDecision.Status.CLOSED,
    }:
        event_type = FindingDecisionEvent.EventType.APPROVAL
    else:
        event_type = FindingDecisionEvent.EventType.DECISION
    decision, _ = FindingDecision.objects.update_or_create(
        finding=finding,
        defaults={
            "identity": identity,
            "status": status,
            "assignee": assignee,
            "decided_by": authorized_actor,
            "reason": reason,
            "justification_type": justification_type,
            "comment": comment,
            "expires_at": expires_at,
        },
    )
    FindingDecisionEvent.objects.create(
        finding=finding,
        identity=identity,
        event_type=event_type,
        status=status,
        assignee=assignee,
        actor=authorized_actor,
        reason=reason,
        justification_type=justification_type,
        comment=comment,
        expires_at=expires_at,
    )
    return decision


@transaction.atomic
def review_policy_violation(
    *,
    violation_id: int,
    status: str,
    reason: str,
    actor: Any,
    assignee: Any | None = None,
    justification_type: str = FindingDecision.JustificationType.OTHER,
    comment: str = "",
    expires_at: datetime | None = None,
    require_staff: bool = False,
    require_mcp_permission: bool = False,
) -> PolicyViolationReview:
    """Record an audited review without changing the technical policy outcome."""
    if status not in FindingDecision.Status.values:
        raise FindingDecisionError("Unsupported policy review status")
    reason = reason.strip()
    comment = comment.strip()
    if not reason:
        raise FindingDecisionError("A reason is required")
    if status == FindingDecision.Status.ASSIGNED and assignee is None:
        raise FindingDecisionError("An assignee is required")
    if justification_type not in FindingDecision.JustificationType.values:
        raise FindingDecisionError("Unsupported policy review justification")
    if len(comment) > 4000:
        raise FindingDecisionError("Policy review comment is too long")
    if expires_at is not None and (
        expires_at <= timezone.now()
        or expires_at > timezone.now() + MAX_REVIEW_EXPIRY
    ):
        raise FindingDecisionError("Review expiration must be within five years")
    if not actor.is_authenticated or actor.pk is None:
        raise PermissionDenied("An active operator is required.")
    if require_mcp_permission:
        lock_mcp_permission("allow_finding_decisions")
    asset_id = (
        SecurityPolicyViolation.objects.filter(pk=violation_id)
        .values_list("evaluation__asset_id", flat=True)
        .first()
    )
    if asset_id is None:
        raise FindingDecisionError("Policy violation not found")
    try:
        lock_project_operator(actor, asset_id)
    except DRFPermissionDenied as error:
        raise PermissionDenied("An active operator is required.") from error
    role = Q(is_active=True)
    if require_staff or require_mcp_permission:
        role &= Q(is_staff=True)
    elif not project_isolation_enabled():
        role &= Q(is_staff=True) | Q(is_superuser=True)
    authorized_actor = (
        get_user_model()
        .objects.select_for_update()
        .filter(role, pk=actor.pk)
        .first()
    )
    if authorized_actor is None:
        raise PermissionDenied("An active operator is required.")
    violation = (
        SecurityPolicyViolation.objects.select_for_update()
        .select_related("evaluation__asset")
        .filter(pk=violation_id, evaluation__asset_id=asset_id)
        .first()
    )
    if violation is None:
        raise FindingDecisionError("Policy violation not found")
    previous = PolicyViolationReview.objects.filter(violation=violation).first()
    previous_is_active = previous is not None and (
        previous.expires_at is None or previous.expires_at > timezone.now()
    )
    if (
        status == FindingDecision.Status.OPEN
        and previous_is_active
        and previous is not None
        and previous.status != FindingDecision.Status.OPEN
    ):
        event_type = FindingDecisionEvent.EventType.REVOCATION
    elif status in {
        FindingDecision.Status.ACCEPTED_RISK,
        FindingDecision.Status.FALSE_POSITIVE,
        FindingDecision.Status.CLOSED,
    }:
        event_type = FindingDecisionEvent.EventType.APPROVAL
    else:
        event_type = FindingDecisionEvent.EventType.DECISION
    review, _created = PolicyViolationReview.objects.update_or_create(
        violation=violation,
        defaults={
            "status": status,
            "justification_type": justification_type,
            "reason": reason,
            "comment": comment,
            "assignee": assignee,
            "decided_by": authorized_actor,
            "expires_at": expires_at,
        },
    )
    PolicyViolationReviewEvent.objects.create(
        violation=violation,
        event_type=event_type,
        status=status,
        justification_type=justification_type,
        reason=reason,
        comment=comment,
        assignee=assignee,
        actor=authorized_actor,
        expires_at=expires_at,
    )
    return review


@transaction.atomic
def reevaluate_findings(
    *, scan_run_id: int | None = None, vulnerability_ids: Iterable[int] | None = None
) -> int:
    """Reevaluate saved findings without invoking asset scanners."""
    findings: QuerySet[Finding] = Finding.objects.select_related(
        "asset",
        "component_occurrence__component",
        "vulnerability",
    ).prefetch_related(
        "vulnerability__advisory_records",
        "vulnerability__merged_members__advisory_records",
        "vulnerability__merged_into__advisory_records",
        "vulnerability__merged_into__merged_members__advisory_records",
    )
    if scan_run_id is not None:
        findings = findings.filter(scan_run_id=scan_run_id)
    if vulnerability_ids is not None:
        findings = findings.filter(vulnerability_id__in=vulnerability_ids)
    source_statuses = dict(IntelligenceSource.objects.values_list("provider", "status"))
    project_ids = set(
        findings.exclude(asset__project_id__isnull=True).values_list(
            "asset__project_id", flat=True
        )
    )
    latest_private_revision = PrivateAdvisoryRevision.objects.filter(
        advisory_id=OuterRef("advisory_id")
    ).order_by("-version").values("pk")[:1]
    private_revisions_by_project: dict[int, list[PrivateAdvisoryRevision]] = defaultdict(list)
    if project_ids:
        current_private_revisions = (
            PrivateAdvisoryRevision.objects.filter(
                pk=Subquery(latest_private_revision),
                status=PrivateAdvisoryRevision.Status.PUBLISHED,
                advisory__project_id__in=project_ids,
                related_vulnerability__isnull=False,
            )
            .select_related("advisory")
            .order_by("advisory__project_id", "related_vulnerability_id", "pk")
        )
        for revision in current_private_revisions:
            private_revisions_by_project[revision.advisory.project_id].append(revision)
    evaluated_at = timezone.now()
    evaluated = 0
    for finding in findings.iterator(chunk_size=200):
        vulnerability = _resolve_finding_vulnerability(finding)
        if vulnerability is not None and finding.vulnerability_id != vulnerability.pk:
            finding.vulnerability = vulnerability
        records: list[AdvisoryRecord] = []
        private_revisions: list[PrivateAdvisoryRevision] = []
        if finding.vulnerability is not None:
            root = finding.vulnerability.merged_into or finding.vulnerability
            group = [root, *root.merged_members.all()]
            group_ids_for_vulnerability = {member.pk for member in group}
            records = [
                record
                for member in group
                for record in member.advisory_records.all()
                if record.is_active
            ]
            if finding.asset.project_id is not None:
                private_revisions = [
                    revision
                    for revision in private_revisions_by_project.get(
                        finding.asset.project_id, []
                    )
                    if revision.related_vulnerability_id in group_ids_for_vulnerability
                ]
        affected_status, confidence, correlation_evidence = _evaluate_applicability(
            finding,
            records,
            source_statuses,
            private_revisions,
        )
        evidence = finding.evidence
        if not isinstance(evidence, dict):
            raise CorrelationError("Finding evidence is not a JSON object")
        finding.evidence = {
            **evidence,
            "correlation": {
                "affected_status": affected_status,
                "confidence": confidence,
                "evaluated_at": evaluated_at.isoformat(),
                "evidence": correlation_evidence,
            },
        }
        finding.affected_status = affected_status
        finding.confidence = confidence
        finding.evaluated_at = evaluated_at
        finding.save(
            update_fields=[
                "vulnerability",
                "affected_status",
                "confidence",
                "evaluated_at",
                "evidence",
            ]
        )
        assessment = _risk_assessment(
            finding,
            records,
            affected_status,
            source_statuses,
        )
        RiskAssessment.objects.update_or_create(
            finding=finding,
            defaults=assessment,
        )
        evaluated += 1
    return evaluated


def recent_decision_events_prefetch() -> Prefetch[str, QuerySet[FindingDecisionEvent], str]:
    return Prefetch(
        "decision_events",
        queryset=FindingDecisionEvent.objects.order_by("-created_at", "-id")[:50],
        to_attr="recent_finding_decision_events",
    )


def recent_decision_events(finding: Finding) -> list[FindingDecisionEvent]:
    identity = getattr(finding, "identity", None)
    if identity is not None:
        events: list[FindingDecisionEvent] | None = getattr(
            identity, "prefetched_review_events", None
        )
        if events is None:
            return list(identity.review_events.select_related("actor", "assignee").order_by(
                "-created_at", "-id"
            )[:50])
        return [event for event in events if isinstance(event, FindingDecisionEvent)]
    events = getattr(finding, "recent_finding_decision_events", None)
    if events is None:
        return list(finding.decision_events.select_related("actor", "assignee").order_by(
            "-created_at", "-id"
        )[:50])
    return [event for event in events if isinstance(event, FindingDecisionEvent)]


def latest_finding_observations(findings: QuerySet[Finding]) -> QuerySet[Finding]:
    """Keep the latest observation per asset, source, kind and fingerprint."""
    latest = Finding.objects.filter(
        asset_id=OuterRef("asset_id"),
        source=OuterRef("source"),
        kind=OuterRef("kind"),
        fingerprint=OuterRef("fingerprint"),
    ).order_by("-scan_run_id", "-pk")
    return findings.filter(pk=Subquery(latest.values("pk")[:1]))


def list_finding_summaries(
    *,
    asset_id: int | None,
    affected_status: str | None,
    limit: int,
    offset: int,
    finding_id: int | None = None,
    source: str | None = None,
    search: str | None = None,
    scan_id: int | None = None,
    sort: str = "recent",
    actor_id: int | None = None,
    latest_observations: bool = False,
) -> dict[str, Any]:
    """Return bounded, redacted finding and risk summaries."""
    if affected_status is not None and affected_status not in Finding.AffectedStatus.values:
        raise ValueError("Unsupported affected status")
    findings: QuerySet[Finding] = (
        Finding.objects.select_related(
            "asset",
            "asset__repository",
            "asset__container_image",
            "scan_run",
            "vulnerability",
            "identity",
            "risk_assessment",
            "decision",
            "decision__assignee",
            "decision__decided_by",
        )
        .prefetch_related(
            recent_decision_events_prefetch(),
            Prefetch(
                "identity__decisions",
                queryset=FindingDecision.objects.select_related(
                    "assignee", "decided_by"
                ).order_by("-updated_at", "-pk")[:1],
                to_attr="prefetched_decisions",
            ),
            Prefetch(
                "identity__review_events",
                queryset=FindingDecisionEvent.objects.select_related(
                    "actor", "assignee"
                ).order_by("-created_at", "-id")[:50],
                to_attr="prefetched_review_events",
            ),
        )
        .order_by("-created_at", "-id")
    )
    findings = visible_findings(actor_id, queryset=findings)
    if latest_observations and scan_id is None and finding_id is None:
        findings = latest_finding_observations(findings)
    if asset_id is not None:
        findings = findings.filter(asset_id=asset_id)
    if affected_status is not None:
        findings = findings.filter(affected_status=affected_status)
    if finding_id is not None:
        findings = findings.filter(pk=finding_id)
    if scan_id is not None:
        findings = findings.filter(scan_run_id=scan_id)
    if source is not None:
        if source not in Finding.Source.values:
            raise ValueError("Unsupported finding source")
        findings = findings.filter(source=source)
    if search and search.strip():
        term = search.strip()[:200]
        findings = findings.filter(
            Q(external_id__icontains=term) | Q(package_name__icontains=term)
            | Q(asset__name__icontains=term)
        )
    if sort == "risk":
        findings = findings.order_by(F("risk_assessment__score").desc(nulls_last=True), "-id")
    elif sort != "recent":
        raise ValueError("Unsupported finding sort order")
    total = findings.count()
    items: list[dict[str, Any]] = []
    for finding in findings[offset : offset + limit]:
        finding_evidence = finding.evidence
        if not isinstance(finding_evidence, dict):
            raise CorrelationError("Finding evidence is not a JSON object")
        aliases = finding_evidence.get("aliases", [])
        if not isinstance(aliases, list) or any(not isinstance(item, str) for item in aliases):
            raise CorrelationError("Finding aliases are invalid")
        correlation = finding_evidence.get("correlation", {})
        if not isinstance(correlation, dict):
            raise CorrelationError("Finding correlation evidence is invalid")
        correlation_evidence = correlation.get("evidence", [])
        if not isinstance(correlation_evidence, list) or any(
            not isinstance(item, dict) for item in correlation_evidence
        ):
            raise CorrelationError("Finding correlation evidence is invalid")
        risk_assessment = getattr(finding, "risk_assessment", None)
        risk_summary = None
        if risk_assessment is not None:
            if not isinstance(risk_assessment.factors, dict):
                raise CorrelationError("Risk assessment factors are invalid")
            risk_summary = {
                "score": risk_assessment.score,
                "level": risk_assessment.level,
                "policy_version": risk_assessment.policy_version,
                "factors": risk_assessment.factors,
                "explanation": risk_assessment.explanation,
                "assessed_at": risk_assessment.assessed_at,
            }
        decision = effective_finding_decision(finding)
        decision_summary = (
            serialize_finding_decision(decision, finding_id=finding.pk)
            if decision is not None else None
        )
        decision_events = [
            {
                "event_type": event.event_type,
                "finding_id": event.finding_id,
                "status": event.status,
                "assignee_id": event.assignee_id,
                "actor_id": event.actor_id,
                "reason": event.reason,
                "justification_type": event.justification_type,
                "comment": event.comment,
                "expires_at": event.expires_at,
                "created_at": event.created_at,
            }
            for event in recent_decision_events(finding)
        ]
        items.append(
            {
                "id": finding.pk,
                "asset_id": finding.asset_id,
                "asset_name": finding.asset.name,
                "scan_run_id": finding.scan_run_id,
                "asset_source_status": scan_source_status_for_asset(
                    asset=finding.asset, metadata=finding.scan_run.metadata
                ),
                "vulnerability_id": finding.vulnerability_id,
                "canonical_id": (
                    finding.vulnerability.canonical_id
                    if finding.vulnerability is not None
                    else None
                ),
                "source": finding.source,
                "kind": finding.kind,
                "external_id": finding.external_id,
                "aliases": aliases,
                "package_name": finding.package_name,
                "package_version": finding.package_version,
                "severity": finding.severity,
                "title": finding.title,
                "source_path": finding.source_path,
                "line_number": finding.line_number,
                "affected_status": finding.affected_status,
                "confidence": finding.confidence,
                "evaluated_at": finding.evaluated_at,
                "correlation_evidence": correlation_evidence,
                "risk_assessment": risk_summary,
                "decision": decision_summary,
                "decision_events": decision_events,
            }
        )
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@transaction.atomic
def search_component_impact(
    *,
    purl: str | None = None,
    name: str | None = None,
    version: str | None = None,
    vulnerability: str | None = None,
    limit: int = 25,
    offset: int = 0,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Search authorized SBOM occurrences and their matching vulnerability findings."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("Offset must be non-negative.")
    filters = {
        "purl": purl.strip() if purl and purl.strip() else None,
        "name": name.strip() if name and name.strip() else None,
        "version": version.strip() if version and version.strip() else None,
        "vulnerability": (
            vulnerability.strip() if vulnerability and vulnerability.strip() else None
        ),
    }
    if not any(filters.values()):
        raise ValueError("At least one component or vulnerability filter is required.")
    if any(value is not None and len(value) > 512 for value in filters.values()):
        raise ValueError("Search filters cannot exceed 512 characters.")

    visible_asset_ids = visible_assets(actor_id).values("pk")
    occurrences = (
        ComponentOccurrence.objects.filter(
            sbom_document__scan_run__asset_id__in=visible_asset_ids
        )
        .select_related(
            "component",
            "sbom_document__scan_run__asset__project",
            "sbom_document__scan_run__project_version",
        )
        .order_by("component__name", "version", "pk")
    )
    if filters["purl"] is not None:
        occurrences = occurrences.filter(component__purl__icontains=filters["purl"])
    if filters["name"] is not None:
        occurrences = occurrences.filter(component__name__icontains=filters["name"])
    if filters["version"] is not None:
        occurrences = occurrences.filter(version__icontains=filters["version"])

    finding_filter = Q()
    if filters["vulnerability"] is not None:
        term = filters["vulnerability"]
        finding_filter = (
            Q(vulnerability__canonical_id__icontains=term)
            | Q(external_id__icontains=term)
            | Q(vulnerability__aliases__identifier__icontains=term)
        )
    occurrence_findings = Finding.objects.filter(
        component_occurrence_id=OuterRef("pk"),
        kind=Finding.Kind.VULNERABILITY,
    ).select_related("vulnerability")
    page_findings = Finding.objects.filter(kind=Finding.Kind.VULNERABILITY).select_related(
        "vulnerability"
    )
    if finding_filter:
        occurrence_findings = occurrence_findings.filter(finding_filter)
        page_findings = page_findings.filter(finding_filter)
        occurrences = occurrences.filter(Exists(occurrence_findings))

    total = occurrences.count()
    page = occurrences[offset : offset + limit].prefetch_related(
        Prefetch(
            "findings",
            queryset=page_findings.order_by("vulnerability__canonical_id", "pk"),
            to_attr="impact_findings",
        )
    )
    items = []
    for occurrence in page:
        scan = occurrence.sbom_document.scan_run
        asset = scan.asset
        project = asset.project
        items.append(
            {
                "occurrence_id": occurrence.pk,
                "sbom_document_id": occurrence.sbom_document_id,
                "scan_run_id": scan.pk,
                "asset_id": asset.pk,
                "asset_name": asset.name,
                "project_id": asset.project_id,
                "project_name": project.name if project is not None else None,
                "project_version_id": scan.project_version_id,
                "project_version": (
                    scan.project_version.name if scan.project_version is not None else None
                ),
                "purl": occurrence.component.purl,
                "ecosystem": occurrence.component.ecosystem,
                "name": occurrence.component.name,
                "version": occurrence.version,
                "relationship": occurrence.relationship,
                "scope": occurrence.scope,
                "vulnerabilities": [
                    {
                        "finding_id": finding.pk,
                        "vulnerability_id": finding.vulnerability_id,
                        "canonical_id": (
                            finding.vulnerability.canonical_id
                            if finding.vulnerability is not None
                            else None
                        ),
                        "external_id": finding.external_id,
                        "affected_status": finding.affected_status,
                        "severity": finding.severity,
                    }
                    for finding in occurrence.impact_findings
                ],
            }
        )
    return {"total": total, "limit": limit, "offset": offset, "items": items}
