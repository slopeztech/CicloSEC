"""Validated CycloneDX/SPDX JSON import, normalization, storage, and export."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonValidator
from django.db import transaction
from django.utils import timezone
from packageurl import PackageURL
from spdx_tools.spdx.model.package import ExternalPackageRefCategory, Package
from spdx_tools.spdx.model.relationship import RelationshipType
from spdx_tools.spdx.parser.error import SPDXParsingError
from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

from ciclosec.inventory.limits import MAX_SBOM_SIZE_BYTES as MAX_SBOM_SIZE_BYTES
from ciclosec.inventory.models import (
    Component,
    ComponentDependency,
    ComponentLicenseDeclaration,
    ComponentOccurrence,
    SBOMDocument,
    SBOMService,
    SBOMServiceDataFlow,
    SBOMServiceEndpoint,
)
from ciclosec.scans.models import ScanRun

MAX_SBOM_COMPONENTS = 100_000
MAX_SBOM_SERVICES = 10_000
MAX_SBOM_SERVICE_ENDPOINTS = 50_000
MAX_SBOM_SERVICE_DATA_FLOWS = 50_000
MAX_SBOM_SERVICE_FLOW_REFS = 100
CYCLONEDX_SCHEMA_VERSIONS = {
    "1.2": SchemaVersion.V1_2,
    "1.3": SchemaVersion.V1_3,
    "1.4": SchemaVersion.V1_4,
    "1.5": SchemaVersion.V1_5,
    "1.6": SchemaVersion.V1_6,
    "1.7": SchemaVersion.V1_7,
}


class SBOMValidationError(ValueError):
    """Raised when an SBOM is invalid, unsupported, or exceeds limits."""


@dataclass(frozen=True)
class NormalizedLicense:
    """A license declaration and its source location in one SBOM component."""

    provenance: str
    source_location: str
    raw_value: str | None
    expression: str | None


@dataclass(frozen=True)
class NormalizedComponent:
    """Package information normalized from one SBOM component entry."""

    bom_ref: str
    name: str
    version: str
    purl: str | None
    ecosystem: str
    component_type: str
    relationship: str
    scope: str
    path: str
    license_declarations: tuple[NormalizedLicense, ...]


@dataclass(frozen=True)
class NormalizedServiceDataFlow:
    """A service data-flow classification and its declared references."""

    flow: str
    classification: str
    source_refs: tuple[str, ...]
    destination_refs: tuple[str, ...]


@dataclass(frozen=True)
class NormalizedService:
    """Supported provider, endpoint, and trust metadata for one CycloneDX service."""

    bom_ref: str
    group: str
    name: str
    version: str
    description: str
    provider_name: str
    provider_urls: tuple[str, ...]
    authenticated: bool | None
    x_trust_boundary: bool | None
    endpoints: tuple[str, ...]
    data_flows: tuple[NormalizedServiceDataFlow, ...]


@dataclass(frozen=True)
class ParsedSBOM:
    """Validated SBOM payload with normalized package and dependency data."""

    format: str
    format_version: str
    generated_at: datetime
    payload: dict[str, Any]
    components: tuple[NormalizedComponent, ...]
    root_component_refs: tuple[str, ...]
    dependencies: tuple[tuple[str, str], ...]
    services: tuple[NormalizedService, ...] = ()
    source_checksum_sha256: str = ""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SBOMValidationError("SBOM JSON contains a duplicate object key.")
        result[key] = value
    return result


def _canonicalize_payload(payload: str | bytes | Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    if isinstance(payload, bytes):
        if len(payload) > MAX_SBOM_SIZE_BYTES:
            raise SBOMValidationError("SBOM exceeds the maximum permitted size.")
        try:
            payload = payload.decode("utf-8")
        except UnicodeDecodeError:
            raise SBOMValidationError("SBOM JSON must be UTF-8 encoded.") from None

    if isinstance(payload, str):
        if len(payload.encode("utf-8")) > MAX_SBOM_SIZE_BYTES:
            raise SBOMValidationError("SBOM exceeds the maximum permitted size.")
        try:
            parsed = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
        except SBOMValidationError:
            raise
        except json.JSONDecodeError:
            raise SBOMValidationError("SBOM does not contain valid JSON.") from None
    elif isinstance(payload, Mapping):
        parsed = dict(payload)
    else:
        raise SBOMValidationError("SBOM payload must be a JSON object or UTF-8 JSON text.")

    if not isinstance(parsed, dict):
        raise SBOMValidationError("SBOM JSON root must be an object.")
    try:
        canonical_text = json.dumps(
            parsed,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        raise SBOMValidationError("SBOM payload cannot be represented as valid JSON.") from None
    if len(canonical_text.encode("utf-8")) > MAX_SBOM_SIZE_BYTES:
        raise SBOMValidationError("SBOM exceeds the maximum permitted size.")
    return canonical_text, parsed


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return timezone.now()
        if timezone.is_naive(parsed):
            return timezone.make_aware(parsed, timezone=UTC)
        return parsed
    if isinstance(value, datetime):
        if timezone.is_naive(value):
            return timezone.make_aware(value, timezone=UTC)
        return value
    return timezone.now()


def _normalize_purl(value: Any) -> tuple[str | None, str, str | None]:
    if value is None:
        return None, "unknown", None
    if not isinstance(value, str):
        raise SBOMValidationError("SBOM component package URL must be a string.")
    try:
        package_url = PackageURL.from_string(value)
    except ValueError:
        raise SBOMValidationError("SBOM contains an invalid package URL.") from None
    return package_url.to_string(), package_url.type, package_url.version


def _classify_components(
    components: list[dict[str, Any]],
    root_refs: set[str],
    dependencies: set[tuple[str, str]],
) -> tuple[NormalizedComponent, ...]:
    refs: set[str] = set()
    parsed_components: list[NormalizedComponent] = []
    for index, item in enumerate(components):
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise SBOMValidationError("SBOM component is missing a valid name.")
        bom_ref = item.get("bom-ref") or item.get("SPDXID") or f"ciclosec-component-{index + 1}"
        if not isinstance(bom_ref, str) or not bom_ref:
            raise SBOMValidationError("SBOM component reference must be a non-empty string.")
        if bom_ref in refs:
            raise SBOMValidationError("SBOM contains duplicate component references.")
        refs.add(bom_ref)

        purl, ecosystem, purl_version = _normalize_purl(item.get("purl"))
        declared_version = item.get("version")
        if declared_version is not None and not isinstance(declared_version, str):
            raise SBOMValidationError("SBOM component version must be a string.")
        if declared_version and purl_version and declared_version != purl_version:
            raise SBOMValidationError("SBOM component version conflicts with its package URL.")
        source_path = str(item.get("_ciclosec_source_path", f"components[{index}]"))
        declared_spdx_license = item.get("_ciclosec_spdx_license_declared")
        license_declarations: tuple[NormalizedLicense, ...]
        if item.get("_ciclosec_is_spdx_package"):
            license_declarations = (
                (
                    NormalizedLicense(
                        provenance="not_declared",
                        source_location=f"{source_path}.licenseDeclared",
                        raw_value=None,
                        expression=None,
                    ),
                )
                if declared_spdx_license is None
                else (
                    NormalizedLicense(
                        provenance="spdx_declared",
                        source_location=f"{source_path}.licenseDeclared",
                        raw_value=str(declared_spdx_license),
                        expression=str(declared_spdx_license),
                    ),
                )
            )
        else:
            raw_licenses = item.get("licenses")
            license_declarations = ()
            if isinstance(raw_licenses, list):
                normalized_licenses: list[NormalizedLicense] = []
                for license_index, declaration in enumerate(raw_licenses):
                    if not isinstance(declaration, dict):
                        continue
                    location = f"{source_path}.licenses[{license_index}]"
                    expression = declaration.get("expression")
                    license_item = declaration.get("license")
                    if isinstance(expression, str):
                        normalized_licenses.append(
                            NormalizedLicense(
                                provenance="cyclonedx_expression",
                                source_location=f"{location}.expression",
                                raw_value=expression,
                                expression=expression,
                            )
                        )
                    elif isinstance(license_item, dict) and isinstance(
                        license_item.get("id"), str
                    ):
                        identifier = license_item["id"]
                        normalized_licenses.append(
                            NormalizedLicense(
                                provenance="cyclonedx_id",
                                source_location=f"{location}.license.id",
                                raw_value=identifier,
                                expression=identifier,
                            )
                        )
                    elif isinstance(license_item, dict) and isinstance(
                        license_item.get("name"), str
                    ):
                        normalized_licenses.append(
                            NormalizedLicense(
                                provenance="cyclonedx_name",
                                source_location=f"{location}.license.name",
                                raw_value=license_item["name"],
                                expression=None,
                            )
                        )
                license_declarations = tuple(normalized_licenses)
            if not license_declarations:
                license_declarations = (
                    NormalizedLicense(
                        provenance="not_declared",
                        source_location=f"{source_path}.licenses",
                        raw_value=None,
                        expression=None,
                    ),
                )
        component = NormalizedComponent(
            bom_ref=bom_ref,
            name=name.strip(),
            version=declared_version or purl_version or "",
            purl=purl,
            ecosystem=ecosystem,
            component_type=str(item.get("type") or item.get("primary_package_purpose") or ""),
            relationship=ComponentOccurrence.Relationship.UNKNOWN,
            scope=str(item.get("scope") or ""),
            path=str(item.get("path") or ""),
            license_declarations=license_declarations,
        )
        limits = (
            (component.bom_ref, 512), (component.name, 512), (component.version, 512),
            (component.purl or "", 2048), (component.ecosystem, 128),
            (component.component_type, 64), (component.scope, 64), (component.path, 2048),
        )
        if any(len(value) > limit for value, limit in limits):
            raise SBOMValidationError("SBOM component field exceeds the storage limit.")
        parsed_components.append(component)

    if len(parsed_components) > MAX_SBOM_COMPONENTS:
        raise SBOMValidationError("SBOM exceeds the maximum permitted component count.")
    if not root_refs.issubset(refs):
        raise SBOMValidationError("SBOM root dependency references an unknown component.")
    for source_ref, target_ref in dependencies:
        if source_ref not in refs or target_ref not in refs:
            raise SBOMValidationError("SBOM dependency references an unknown component.")
        if source_ref == target_ref:
            raise SBOMValidationError("SBOM dependency cannot reference itself.")

    edges: dict[str, set[str]] = defaultdict(set)
    for source_ref, target_ref in dependencies:
        edges[source_ref].add(target_ref)
    directly_referenced = root_refs
    visited = set(directly_referenced)
    pending = deque(directly_referenced)
    while pending:
        current = pending.popleft()
        for target in edges[current]:
            if target not in visited:
                visited.add(target)
                pending.append(target)
    transitive_refs = visited - directly_referenced

    return tuple(
        NormalizedComponent(
            bom_ref=component.bom_ref,
            name=component.name,
            version=component.version,
            purl=component.purl,
            ecosystem=component.ecosystem,
            component_type=component.component_type,
            relationship=(
                ComponentOccurrence.Relationship.DIRECT
                if component.bom_ref in directly_referenced
                else ComponentOccurrence.Relationship.TRANSITIVE
                if component.bom_ref in transitive_refs
                else ComponentOccurrence.Relationship.UNKNOWN
            ),
            scope=component.scope,
            path=component.path,
            license_declarations=component.license_declarations,
        )
        for component in parsed_components
    )


def _parse_cyclonedx(
    canonical_text: str,
    payload: dict[str, Any],
) -> ParsedSBOM:
    if payload.get("bomFormat") != "CycloneDX":
        raise SBOMValidationError("SBOM format marker is not CycloneDX.")
    spec_version = payload.get("specVersion")
    schema_version = CYCLONEDX_SCHEMA_VERSIONS.get(str(spec_version))
    if schema_version is None:
        raise SBOMValidationError("CycloneDX specification version is not supported.")
    validation_error = JsonValidator(schema_version).validate_str(canonical_text)
    if validation_error is not None:
        raise SBOMValidationError("CycloneDX document does not conform to its JSON schema.")

    raw_components: list[dict[str, Any]] = []

    def collect_components(items: Any, source_path: str = "components") -> None:
        if not isinstance(items, list):
            return
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                raise SBOMValidationError("CycloneDX component entry must be an object.")
            item_source_path = f"{source_path}[{index}]"
            if item.get("type") not in {"file", "data"}:
                component_entry = dict(item)
                component_entry["_ciclosec_source_path"] = item_source_path
                raw_components.append(component_entry)
            collect_components(item.get("components", []), f"{item_source_path}.components")

    collect_components(payload.get("components", []))

    metadata = payload.get("metadata")
    root_component = metadata.get("component") if isinstance(metadata, dict) else None
    root_ref = root_component.get("bom-ref") if isinstance(root_component, dict) else None
    graph: dict[str, list[str]] = {}
    raw_dependencies = payload.get("dependencies", [])
    if isinstance(raw_dependencies, list):
        for dependency in raw_dependencies:
            if not isinstance(dependency, dict):
                raise SBOMValidationError("CycloneDX dependency entry must be an object.")
            source = dependency.get("ref")
            targets = dependency.get("dependsOn", [])
            if not isinstance(source, str) or not isinstance(targets, list):
                raise SBOMValidationError("CycloneDX dependency graph is malformed.")
            if not all(isinstance(target, str) for target in targets):
                raise SBOMValidationError("CycloneDX dependency target must be a string.")
            if source in graph:
                raise SBOMValidationError("CycloneDX contains duplicate dependency references.")
            graph[source] = targets

    component_refs = {
        str(item.get("bom-ref")) for item in raw_components if isinstance(item.get("bom-ref"), str)
    }
    if root_ref is None:
        root_refs_raw = [
            target
            for source, targets in graph.items()
            if source not in component_refs
            for target in targets
        ]
    else:
        root_refs_raw = graph.get(root_ref, [])
    root_refs = set(root_refs_raw)
    if not root_refs.issubset(component_refs):
        raise SBOMValidationError("CycloneDX root dependency references an unknown component.")
    edges = {
        (source, target)
        for source, targets in graph.items()
        if source in component_refs
        for target in targets
    }
    parsed_components = _classify_components(raw_components, root_refs, edges)
    used_refs = {component.bom_ref for component in parsed_components}
    if isinstance(root_ref, str):
        used_refs.add(root_ref)
    parsed_services = _normalize_cyclonedx_services(payload, used_refs)
    timestamp = metadata.get("timestamp") if isinstance(metadata, dict) else None
    return ParsedSBOM(
        format=SBOMDocument.Format.CYCLONEDX,
        format_version=str(spec_version),
        generated_at=_parse_timestamp(timestamp),
        payload=payload,
        components=parsed_components,
        root_component_refs=tuple(sorted(root_refs)),
        dependencies=tuple(sorted(edges)),
        services=parsed_services,
    )


def _normalize_cyclonedx_services(
    payload: dict[str, Any],
    used_refs: set[str],
) -> tuple[NormalizedService, ...]:
    raw_services = payload.get("services", [])
    if not isinstance(raw_services, list):
        raise SBOMValidationError("CycloneDX services must be an array.")
    if len(raw_services) > MAX_SBOM_SERVICES:
        raise SBOMValidationError("CycloneDX service count exceeds the supported limit.")

    services: list[NormalizedService] = []
    endpoint_count = 0
    provider_url_count = 0
    data_flow_count = 0
    for index, item in enumerate(raw_services):
        if not isinstance(item, dict):
            raise SBOMValidationError("CycloneDX service entry must be an object.")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise SBOMValidationError("CycloneDX service is missing a valid name.")
        bom_ref = item.get("bom-ref") or f"ciclosec-service-{index + 1}"
        if not isinstance(bom_ref, str) or not bom_ref or len(bom_ref) > 512:
            raise SBOMValidationError("CycloneDX service reference is invalid.")
        if bom_ref in used_refs:
            raise SBOMValidationError("CycloneDX service references must be unique.")
        used_refs.add(bom_ref)

        group = item.get("group") or ""
        version = item.get("version") or ""
        description = item.get("description") or ""
        if (
            not isinstance(group, str)
            or len(group) > 512
            or not isinstance(version, str)
            or len(version) > 512
            or not isinstance(description, str)
            or len(description) > 4000
            or len(name.strip()) > 512
        ):
            raise SBOMValidationError("CycloneDX service field exceeds the storage limit.")

        provider = item.get("provider") or {}
        if not isinstance(provider, dict):
            raise SBOMValidationError("CycloneDX service provider must be an object.")
        provider_name = provider.get("name") or ""
        provider_urls = provider.get("url") or []
        if (
            not isinstance(provider_name, str)
            or len(provider_name) > 512
            or not isinstance(provider_urls, list)
            or any(
                not isinstance(url, str)
                or not url
                or len(url) > 2048
                or any(ord(char) < 32 or ord(char) == 127 for char in url)
                for url in provider_urls
            )
        ):
            raise SBOMValidationError("CycloneDX service provider data is invalid.")

        endpoints = item.get("endpoints") or []
        if (
            not isinstance(endpoints, list)
            or any(
                not isinstance(endpoint, str)
                or not endpoint
                or len(endpoint) > 2048
                or any(ord(char) < 32 or ord(char) == 127 for char in endpoint)
                for endpoint in endpoints
            )
        ):
            raise SBOMValidationError("CycloneDX service endpoints are invalid.")

        raw_flows = item.get("data") or []
        if not isinstance(raw_flows, list):
            raise SBOMValidationError("CycloneDX service data flows must be an array.")
        data_flows: list[NormalizedServiceDataFlow] = []
        for flow_item in raw_flows:
            if not isinstance(flow_item, dict):
                raise SBOMValidationError("CycloneDX service data flow must be an object.")
            flow = flow_item.get("flow") or ""
            classification = flow_item.get("classification") or ""
            source_refs = flow_item.get("source") or []
            destination_refs = flow_item.get("destination") or []
            if (
                not isinstance(flow, str)
                or len(flow) > 24
                or not isinstance(classification, str)
                or len(classification) > 128
                or not isinstance(source_refs, list)
                or not isinstance(destination_refs, list)
                or len(source_refs) > MAX_SBOM_SERVICE_FLOW_REFS
                or len(destination_refs) > MAX_SBOM_SERVICE_FLOW_REFS
                or any(
                    not isinstance(reference, str) or not reference or len(reference) > 512
                    for reference in (*source_refs, *destination_refs)
                )
            ):
                raise SBOMValidationError("CycloneDX service data flow exceeds supported limits.")
            data_flows.append(
                NormalizedServiceDataFlow(
                    flow=flow,
                    classification=classification,
                    source_refs=tuple(source_refs),
                    destination_refs=tuple(destination_refs),
                )
            )

        endpoint_count += len(endpoints)
        provider_url_count += len(provider_urls)
        data_flow_count += len(data_flows)
        if (
            endpoint_count > MAX_SBOM_SERVICE_ENDPOINTS
            or provider_url_count > MAX_SBOM_SERVICE_ENDPOINTS
            or data_flow_count > MAX_SBOM_SERVICE_DATA_FLOWS
        ):
            raise SBOMValidationError("CycloneDX service data exceeds the supported limit.")
        authenticated = item.get("authenticated")
        trust_boundary = item.get("x-trust-boundary")
        if authenticated is not None and type(authenticated) is not bool:
            raise SBOMValidationError("CycloneDX service authentication flag is invalid.")
        if trust_boundary is not None and type(trust_boundary) is not bool:
            raise SBOMValidationError("CycloneDX service trust-boundary flag is invalid.")
        services.append(
            NormalizedService(
                bom_ref=bom_ref,
                group=group,
                name=name.strip(),
                version=version,
                description=description,
                provider_name=provider_name,
                provider_urls=tuple(provider_urls),
                authenticated=authenticated,
                x_trust_boundary=trust_boundary,
                endpoints=tuple(endpoints),
                data_flows=tuple(data_flows),
            )
        )
    return tuple(services)


def _spdx_package_purl(package: Package) -> str | None:
    purls = [
        external_ref.locator
        for external_ref in package.external_references
        if external_ref.reference_type.lower() == "purl"
        and external_ref.category == ExternalPackageRefCategory.PACKAGE_MANAGER
    ]
    if len(set(purls)) > 1:
        raise SBOMValidationError("SPDX package contains conflicting package URLs.")
    return purls[0] if purls else None


def _parse_spdx(canonical_text: str) -> ParsedSBOM:
    with TemporaryDirectory(prefix="ciclosec-sbom-") as directory:
        filename = Path(directory) / "document.spdx.json"
        filename.write_text(canonical_text, encoding="utf-8")
        try:
            document = parse_file(str(filename))
        except (SPDXParsingError, OSError, UnicodeDecodeError, ValueError):
            raise SBOMValidationError("SPDX document could not be parsed.") from None

    validation_messages = validate_full_spdx_document(document)
    if validation_messages:
        raise SBOMValidationError("SPDX document does not conform to its specification.")

    packages = list(document.packages)
    package_ids = {package.spdx_id for package in packages}
    components = [
        {
            "bom-ref": package.spdx_id,
            "name": package.name,
            "version": package.version or "",
            "purl": _spdx_package_purl(package),
            "primary_package_purpose": (
                package.primary_package_purpose.name.lower()
                if package.primary_package_purpose
                else ""
            ),
            "_ciclosec_source_path": f"packages[{index}]",
            "_ciclosec_is_spdx_package": True,
            "_ciclosec_spdx_license_declared": (
                str(package.license_declared) if package.license_declared is not None else None
            ),
        }
        for index, package in enumerate(packages)
    ]
    root_refs: set[str] = set()
    edges: set[tuple[str, str]] = set()
    for relationship in document.relationships:
        source_ref = relationship.spdx_element_id
        target_ref = relationship.related_spdx_element_id
        if not isinstance(target_ref, str):
            continue
        if (
            source_ref == document.creation_info.spdx_id
            and relationship.relationship_type == RelationshipType.DESCRIBES
            and target_ref in package_ids
        ):
            root_refs.add(target_ref)
        elif (
            relationship.relationship_type == RelationshipType.DEPENDS_ON
            and source_ref in package_ids
            and target_ref in package_ids
        ):
            edges.add((source_ref, target_ref))

    parsed_components = _classify_components(components, root_refs, edges)
    return ParsedSBOM(
        format=SBOMDocument.Format.SPDX,
        format_version=document.creation_info.spdx_version,
        generated_at=_parse_timestamp(document.creation_info.created),
        payload=json.loads(canonical_text),
        components=parsed_components,
        root_component_refs=tuple(sorted(root_refs)),
        dependencies=tuple(sorted(edges)),
    )


def parse_sbom(
    sbom_format: str,
    payload: str | bytes | Mapping[str, Any],
) -> ParsedSBOM:
    """Validate and normalize a CycloneDX or SPDX JSON SBOM."""
    try:
        canonical_text, parsed = _canonicalize_payload(payload)
        if sbom_format == SBOMDocument.Format.CYCLONEDX:
            result = _parse_cyclonedx(canonical_text, parsed)
        elif sbom_format == SBOMDocument.Format.SPDX:
            result = _parse_spdx(canonical_text)
        else:
            raise SBOMValidationError("SBOM format must be CycloneDX or SPDX.")
    except RecursionError:
        raise SBOMValidationError("SBOM nesting exceeds the supported depth.") from None
    if isinstance(payload, bytes):
        source = payload
    elif isinstance(payload, str):
        source = payload.encode("utf-8")
    else:
        source = canonical_text.encode("utf-8")
    return replace(result, source_checksum_sha256=hashlib.sha256(source).hexdigest())


@transaction.atomic
def ingest_sbom(
    scan_run: ScanRun,
    sbom_format: str,
    payload: str | bytes | Mapping[str, Any],
    *,
    preserve_original: bool = False,
) -> SBOMDocument:
    """Validate, persist, and normalize an SBOM for one scan execution."""
    if scan_run.status not in {ScanRun.Status.SUCCEEDED, ScanRun.Status.PARTIAL}:
        raise SBOMValidationError("An SBOM can only be attached to a succeeded or partial scan.")
    if preserve_original and not isinstance(payload, (str, bytes)):
        raise SBOMValidationError("SBOM original preservation requires bytes or text.")
    parsed = parse_sbom(sbom_format, payload)
    original: bytes | None = None
    if preserve_original:
        if isinstance(payload, str):
            original = payload.encode("utf-8")
        elif isinstance(payload, bytes):
            original = payload
    return _persist_parsed_sbom(scan_run, parsed, original)


def _persist_parsed_sbom(
    scan_run: ScanRun, parsed: ParsedSBOM, original: bytes | None,
) -> SBOMDocument:
    if (
        original is not None
        and hashlib.sha256(original).hexdigest() != parsed.source_checksum_sha256
    ):
        raise SBOMValidationError("SBOM original does not match the validated document.")
    serialized = json.dumps(
        parsed.payload,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    checksum = hashlib.sha256(serialized).hexdigest()
    existing_document = SBOMDocument.objects.filter(
        scan_run=scan_run,
        format=parsed.format,
    ).first()
    existing_declaration = (
        ComponentLicenseDeclaration.objects.filter(
            occurrence__sbom_document=existing_document
        )
        .select_related("catalog_snapshot")
        .first()
        if existing_document is not None
        else None
    )
    if existing_document is not None and existing_document.checksum_sha256 == checksum:
        catalog_snapshot = (
            existing_declaration.catalog_snapshot
            if existing_declaration is not None
            else None
        )
    else:
        catalog_snapshot = None
    from ciclosec.inventory.licenses import active_license_catalog, persist_license_declarations

    if catalog_snapshot is None:
        catalog_snapshot = active_license_catalog()

    document, _ = SBOMDocument.objects.update_or_create(
        scan_run=scan_run,
        format=parsed.format,
        defaults={
            "format_version": parsed.format_version,
            "checksum_sha256": checksum,
            "generated_at": parsed.generated_at,
            "component_count": len(parsed.components),
            "root_component_refs": list(parsed.root_component_refs),
            "payload": parsed.payload,
            "original_payload": original,
            "original_checksum_sha256": (
                hashlib.sha256(original).hexdigest() if original is not None else ""
            ),
        },
    )
    document.occurrences.all().delete()
    document.services.all().delete()
    occurrences_by_ref: dict[str, ComponentOccurrence] = {}

    for item in parsed.components:
        if item.purl:
            component, _ = Component.objects.get_or_create(
                purl=item.purl,
                defaults={
                    "ecosystem": item.ecosystem,
                    "name": item.name,
                    "component_type": item.component_type,
                },
            )
        else:
            component, _ = Component.objects.get_or_create(
                purl__isnull=True,
                ecosystem=item.ecosystem,
                name=item.name,
                defaults={"component_type": item.component_type},
            )
        occurrence = ComponentOccurrence.objects.create(
            sbom_document=document,
            component=component,
            bom_ref=item.bom_ref,
            version=item.version,
            relationship=item.relationship,
            scope=item.scope,
            path=item.path,
        )
        persist_license_declarations(
            occurrence=occurrence,
            declarations=item.license_declarations,
            snapshot=catalog_snapshot,
        )
        occurrences_by_ref[item.bom_ref] = occurrence

    ComponentDependency.objects.bulk_create(
        [
            ComponentDependency(
                sbom_document=document,
                source=occurrences_by_ref[source_ref],
                target=occurrences_by_ref[target_ref],
            )
            for source_ref, target_ref in parsed.dependencies
        ]
    )
    for service_data in parsed.services:
        service = SBOMService.objects.create(
            sbom_document=document,
            bom_ref=service_data.bom_ref,
            group=service_data.group,
            name=service_data.name,
            version=service_data.version,
            description=service_data.description,
            provider_name=service_data.provider_name,
            provider_urls=list(service_data.provider_urls),
            authenticated=service_data.authenticated,
            x_trust_boundary=service_data.x_trust_boundary,
        )
        SBOMServiceEndpoint.objects.bulk_create(
            [
                SBOMServiceEndpoint(service=service, position=position, uri=endpoint)
                for position, endpoint in enumerate(service_data.endpoints)
            ]
        )
        SBOMServiceDataFlow.objects.bulk_create(
            [
                SBOMServiceDataFlow(
                    service=service,
                    position=position,
                    flow=flow.flow,
                    classification=flow.classification,
                    source_refs=list(flow.source_refs),
                    destination_refs=list(flow.destination_refs),
                )
                for position, flow in enumerate(service_data.data_flows)
            ]
        )
    return document


def export_original_sbom(document: SBOMDocument) -> bytes:
    """Return stored original bytes after an authorized caller checks access."""
    if document.original_payload is None or not document.original_checksum_sha256:
        raise SBOMValidationError("SBOM original bytes are unavailable.")
    original = bytes(document.original_payload)
    if hashlib.sha256(original).hexdigest() != document.original_checksum_sha256:
        raise SBOMValidationError("SBOM original checksum verification failed.")
    return original


def export_sbom(document: SBOMDocument, sbom_format: str) -> str:
    """Serialize a validated SBOM without converting between formats."""
    if sbom_format not in {SBOMDocument.Format.CYCLONEDX, SBOMDocument.Format.SPDX}:
        raise SBOMValidationError("SBOM format must be CycloneDX or SPDX.")
    if sbom_format != document.format:
        raise SBOMValidationError(
            "Cross-format SBOM export is unsupported because conversion can lose information."
        )

    payload = document.payload
    serialized = json.dumps(
        payload,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    parse_sbom(sbom_format, serialized)
    return serialized
