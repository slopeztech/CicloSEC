"""Read-only SBOM inventory queries."""

from __future__ import annotations

from typing import Any, Literal

from django.db import transaction
from packageurl import PackageURL

from ciclosec.assets.access import visible_assets, visible_scans
from ciclosec.assets.services import get_scan_source_status
from ciclosec.inventory.models import (
    ComponentDependency,
    ComponentLicenseDeclaration,
    ComponentOccurrence,
    LicenseExportAuditEntry,
    LicenseGroup,
    LicenseGroupMember,
    SBOMDocument,
    SBOMService,
)
from ciclosec.scans.models import ScanRun

MAX_GRAPH_DEPTH = 10
MAX_GRAPH_NODES = 500
MAX_GRAPH_EDGES_PER_NODE = 10
MAX_LICENSE_EXPORT_ROWS = 100_000


def get_license_catalog() -> dict[str, Any]:
    """Return the active local SPDX catalog metadata and identifiers."""
    from ciclosec.inventory.licenses import active_license_catalog

    snapshot = active_license_catalog()
    return {
        "snapshot_id": snapshot.pk,
        "spdx_version": snapshot.spdx_version,
        "provider_version": snapshot.provider_version,
        "checksum_sha256": snapshot.checksum_sha256,
        "source_url": snapshot.source_url,
        "attribution": snapshot.attribution,
        "identifiers": snapshot.identifiers,
    }


def list_license_groups() -> list[dict[str, Any]]:
    """Return editable license groups and their SPDX identifiers."""
    return [
        {
            "id": group.pk,
            "name": group.name,
            "description": group.description,
            "license_identifiers": [
                member.license_identifier for member in group.members.all()
            ],
        }
        for group in LicenseGroup.objects.prefetch_related("members").order_by("name", "id")
    ]


def _asset_sbom_document(
    *, asset_id: int, scan_run_id: int | None, actor_id: int | None
) -> SBOMDocument | None:
    if not visible_assets(actor_id).filter(pk=asset_id).exists():
        raise ValueError("Asset does not exist")
    if scan_run_id is not None:
        scan_run = visible_scans(
            actor_id, queryset=ScanRun.objects.filter(asset_id=asset_id)
        ).filter(pk=scan_run_id).first()
        if scan_run is None:
            raise ValueError("Scan run does not belong to the requested asset")
        return (
            SBOMDocument.objects.filter(scan_run=scan_run)
            .order_by("-generated_at", "-id")
            .first()
        )
    return (
        SBOMDocument.objects.filter(
            scan_run__in=visible_scans(
                actor_id, queryset=ScanRun.objects.filter(asset_id=asset_id)
            )
        )
        .order_by("-scan_run__created_at", "-generated_at", "-id")
        .first()
    )


def _license_declaration_data(
    declaration: ComponentLicenseDeclaration,
    group_names: dict[str, list[str]],
) -> dict[str, Any]:
    return {
        "provenance": declaration.provenance,
        "source_location": declaration.source_location,
        "raw_value": declaration.raw_value,
        "expression": declaration.expression,
        "normalized_expression": declaration.normalized_expression,
        "status": declaration.status,
        "license_identifiers": declaration.license_identifiers,
        "unresolved_identifiers": declaration.unresolved_identifiers,
        "catalog": {
            "snapshot_id": declaration.catalog_snapshot_id,
            "spdx_version": declaration.catalog_snapshot.spdx_version,
            "checksum_sha256": declaration.catalog_snapshot.checksum_sha256,
            "attribution": declaration.catalog_snapshot.attribution,
        },
        "groups": sorted({
            name
            for identifier in declaration.license_identifiers
            for name in group_names.get(identifier, [])
        }),
    }


def list_asset_licenses(
    *,
    asset_id: int,
    scan_run_id: int | None = None,
    limit: int = 100,
    offset: int = 0,
    status: str | None = None,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Return paginated component license evidence from an authorized SBOM."""
    document = _asset_sbom_document(
        asset_id=asset_id, scan_run_id=scan_run_id, actor_id=actor_id
    )
    occurrences = (
        ComponentOccurrence.objects.filter(sbom_document=document)
        .select_related("component")
        .prefetch_related("license_declarations__catalog_snapshot")
        .order_by("component__name", "version", "id")
        if document is not None
        else ComponentOccurrence.objects.none()
    )
    if status is not None:
        occurrences = occurrences.filter(license_declarations__status=status).distinct()
    total = occurrences.count()
    page = list(occurrences[offset : offset + limit])
    identifiers = {
        identifier
        for occurrence in page
        for declaration in occurrence.license_declarations.all()
        for identifier in declaration.license_identifiers
    }
    group_names: dict[str, list[str]] = {}
    for identifier, name in LicenseGroupMember.objects.filter(
        license_identifier__in=identifiers
    ).values_list("license_identifier", "group__name"):
        group_names.setdefault(identifier, []).append(name)

    return {
        "asset_id": asset_id,
        "scan_run_id": document.scan_run_id if document is not None else scan_run_id,
        "sbom_format": document.format if document is not None else None,
        "sbom_checksum_sha256": document.checksum_sha256 if document is not None else None,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "occurrence_id": occurrence.pk,
                "component_id": occurrence.component_id,
                "name": occurrence.component.name,
                "ecosystem": occurrence.component.ecosystem,
                "purl": occurrence.component.purl,
                "version": occurrence.version,
                "relationship": occurrence.relationship,
                "scope": occurrence.scope,
                "declarations": [
                    _license_declaration_data(declaration, group_names)
                    for declaration in occurrence.license_declarations.all()
                ],
            }
            for occurrence in page
        ],
    }


def export_asset_licenses(
    *,
    asset_id: int,
    scan_run_id: int | None = None,
    actor_id: int,
    channel: Literal["API", "MCP"],
) -> tuple[list[str], list[list[str]]]:
    """Return an authorized, bounded CSV representation of license evidence."""
    from ciclosec.assets.access import require_project_permission
    from ciclosec.assets.models import Asset

    asset = visible_assets(actor_id, queryset=Asset.objects.select_related("project")).filter(
        pk=asset_id
    ).first()
    if asset is None:
        raise ValueError("Asset does not exist")
    require_project_permission(actor_id, asset.project_id, "export_sbom")
    document = _asset_sbom_document(
        asset_id=asset_id, scan_run_id=scan_run_id, actor_id=actor_id
    )
    if document is None:
        raise ValueError("No SBOM is available for the requested asset and scan")
    occurrences = (
        ComponentOccurrence.objects.filter(sbom_document=document)
        .select_related("component")
        .prefetch_related("license_declarations__catalog_snapshot")
        .order_by("component__name", "version", "id")[: MAX_LICENSE_EXPORT_ROWS + 1]
    )
    rows: list[list[str]] = []
    for occurrence in occurrences:
        for declaration in occurrence.license_declarations.all():
            rows.append([
                str(asset_id),
                str(document.scan_run_id),
                occurrence.component.name,
                occurrence.version,
                declaration.normalized_expression,
                declaration.status,
                declaration.provenance,
                declaration.source_location,
                declaration.catalog_snapshot.spdx_version,
            ])
            if len(rows) > MAX_LICENSE_EXPORT_ROWS:
                raise ValueError("License export exceeds the maximum row count")
    snapshot_checksums = list(
        ComponentLicenseDeclaration.objects.filter(
            occurrence__sbom_document=document
        )
        .values_list("catalog_snapshot__checksum_sha256", flat=True)
        .distinct()
        .order_by("catalog_snapshot__checksum_sha256")
    )
    LicenseExportAuditEntry.objects.create(
        actor_id=actor_id,
        asset_id=asset_id,
        sbom_document=document,
        sbom_checksum_sha256=document.checksum_sha256,
        catalog_snapshot_checksums=snapshot_checksums,
        row_count=len(rows),
        channel=channel,
    )
    return (
        ["asset_id", "scan_run_id", "component", "version", "license", "status",
         "provenance", "source_location", "catalog_spdx_version"],
        rows,
    )


def list_asset_components(
    *,
    asset_id: int,
    scan_run_id: int | None,
    limit: int,
    offset: int,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Return normalized component identities from one asset's selected SBOM."""
    if not visible_assets(actor_id).filter(pk=asset_id).exists():
        raise ValueError("Asset does not exist")
    if scan_run_id is not None:
        scan_run = visible_scans(
            actor_id, queryset=ScanRun.objects.filter(asset_id=asset_id)
        ).filter(pk=scan_run_id).first()
        if scan_run is None:
            raise ValueError("Scan run does not belong to the requested asset")
        document = (
            SBOMDocument.objects.filter(scan_run=scan_run)
            .select_related("scan_run")
            .order_by("-generated_at", "-id")
            .first()
        )
    else:
        document = (
            SBOMDocument.objects.filter(scan_run__asset_id=asset_id)
            .select_related("scan_run")
            .order_by("-scan_run__created_at", "-generated_at", "-id")
            .first()
        )

    occurrences = (
        ComponentOccurrence.objects.filter(sbom_document=document)
        .select_related("component")
        .order_by("component__name", "version", "id")
        if document is not None
        else ComponentOccurrence.objects.none()
    )
    total = occurrences.count()
    items = [
        {
            "component_id": occurrence.component_id,
            "name": occurrence.component.name,
            "ecosystem": occurrence.component.ecosystem,
            "component_type": occurrence.component.component_type,
            "version": occurrence.version,
            "relationship": occurrence.relationship,
            "scope": occurrence.scope,
        }
        for occurrence in occurrences[offset : offset + limit]
    ]
    return {
        "asset_id": asset_id,
        "scan_run_id": document.scan_run_id if document is not None else scan_run_id,
        "sbom_format": document.format if document is not None else None,
        "sbom_checksum_sha256": document.checksum_sha256 if document is not None else None,
        "sbom_generated_at": document.generated_at if document is not None else None,
        "source_status": (
            get_scan_source_status(asset_id=asset_id, metadata=document.scan_run.metadata)
            if document is not None
            else None
        ),
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    }


@transaction.atomic
def list_asset_services(
    *,
    asset_id: int,
    scan_run_id: int | None = None,
    limit: int = 100,
    offset: int = 0,
    include_endpoints: bool = False,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Return project-scoped service metadata, redacting sensitive URLs by default."""
    from ciclosec.assets.access import require_project_permission
    from ciclosec.assets.models import Asset

    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("Offset must be non-negative.")
    if type(include_endpoints) is not bool:
        raise ValueError("Endpoint disclosure flag must be a boolean.")

    asset = visible_assets(
        actor_id,
        queryset=Asset.objects.select_related("project"),
    ).filter(pk=asset_id).first()
    if asset is None:
        raise ValueError("Asset does not exist")
    if include_endpoints:
        from ciclosec.assets.access import current_project_actor_id

        actor_id = actor_id if actor_id is not None else current_project_actor_id()
        if actor_id is None:
            raise PermissionError("SBOM export permission is required.")
        require_project_permission(actor_id, asset.project_id, "export_sbom")

    visible_asset_scans = visible_scans(
        actor_id,
        queryset=ScanRun.objects.filter(asset_id=asset_id),
    )
    if scan_run_id is not None:
        scan_run = visible_asset_scans.filter(pk=scan_run_id).first()
        if scan_run is None:
            raise ValueError("Scan run does not belong to the requested asset")
        document = (
            SBOMDocument.objects.filter(scan_run=scan_run)
            .order_by("-generated_at", "-id")
            .first()
        )
    else:
        document = (
            SBOMDocument.objects.filter(scan_run__in=visible_asset_scans)
            .select_related("scan_run")
            .order_by("-scan_run__created_at", "-generated_at", "-id")
            .first()
        )

    services = (
        SBOMService.objects.filter(sbom_document=document)
        .prefetch_related("endpoints", "data_flows")
        .order_by("name", "version", "id")
        if document is not None
        else SBOMService.objects.none()
    )
    total = services.count()
    items = []
    for service in services[offset : offset + limit]:
        endpoints = list(service.endpoints.all())
        items.append({
            "id": service.pk,
            "bom_ref": service.bom_ref,
            "group": service.group,
            "name": service.name,
            "version": service.version,
            "description": service.description,
            "provider_name": service.provider_name,
            "provider_urls": (
                service.provider_urls if include_endpoints else []
            ),
            "provider_url_count": len(service.provider_urls),
            "authenticated": service.authenticated,
            "x_trust_boundary": service.x_trust_boundary,
            "endpoints": [endpoint.uri for endpoint in endpoints] if include_endpoints else [],
            "endpoint_count": len(endpoints),
            "endpoints_redacted": bool(endpoints) and not include_endpoints,
            "data_flows": [
                {
                    "flow": flow.flow,
                    "classification": flow.classification,
                    "source_refs": flow.source_refs,
                    "destination_refs": flow.destination_refs,
                }
                for flow in service.data_flows.all()
            ],
        })
    return {
        "asset_id": asset_id,
        "scan_run_id": document.scan_run_id if document is not None else scan_run_id,
        "sbom_document_id": document.pk if document is not None else None,
        "sbom_format": document.format if document is not None else None,
        "sbom_checksum_sha256": document.checksum_sha256 if document is not None else None,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    }


def _visible_sbom_document(document_id: int, actor_id: int | None) -> SBOMDocument:
    document = (
        SBOMDocument.objects.filter(
            pk=document_id,
            scan_run__in=visible_scans(actor_id),
        )
        .select_related("scan_run")
        .first()
    )
    if document is None:
        raise ValueError("SBOM document does not exist")
    return document


def _graph_node(occurrence: ComponentOccurrence) -> dict[str, Any]:
    return {
        "occurrence_id": occurrence.pk,
        "bom_ref": occurrence.bom_ref,
        "component_id": occurrence.component_id,
        "purl": occurrence.component.purl,
        "ecosystem": occurrence.component.ecosystem,
        "name": occurrence.component.name,
        "version": occurrence.version,
        "relationship": occurrence.relationship,
        "scope": occurrence.scope,
    }


def _contains_cycle(edges: list[dict[str, int]]) -> bool:
    adjacency: dict[int, list[int]] = {}
    for edge in edges:
        adjacency.setdefault(edge["source_occurrence_id"], []).append(
            edge["target_occurrence_id"]
        )
    state: dict[int, int] = {}

    def visit(node_id: int) -> bool:
        state[node_id] = 1
        for target_id in adjacency.get(node_id, []):
            if state.get(target_id) == 1:
                return True
            if state.get(target_id, 0) == 0 and visit(target_id):
                return True
        state[node_id] = 2
        return False

    return any(state.get(node_id, 0) == 0 and visit(node_id) for node_id in adjacency)


def get_sbom_dependency_graph(
    *,
    sbom_document_id: int,
    max_depth: int = 3,
    max_nodes: int = 200,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Return a bounded dependency graph for one authorized SBOM document."""
    if (
        isinstance(max_depth, bool)
        or not isinstance(max_depth, int)
        or not 0 <= max_depth <= MAX_GRAPH_DEPTH
    ):
        raise ValueError(f"Depth must be between 0 and {MAX_GRAPH_DEPTH}.")
    if (
        isinstance(max_nodes, bool)
        or not isinstance(max_nodes, int)
        or not 1 <= max_nodes <= MAX_GRAPH_NODES
    ):
        raise ValueError(f"Node limit must be between 1 and {MAX_GRAPH_NODES}.")

    document = _visible_sbom_document(sbom_document_id, actor_id)
    roots_query = ComponentOccurrence.objects.filter(sbom_document=document)
    roots_incomplete = False
    if document.root_component_refs:
        root_refs = list(document.root_component_refs)
        selected_root_refs = root_refs[: max_nodes + 1]
        roots_query = roots_query.filter(bom_ref__in=selected_root_refs)
        root_refs_truncated = len(root_refs) > max_nodes
    else:
        root_refs = []
        roots_query = roots_query.filter(relationship=ComponentOccurrence.Relationship.DIRECT)
        root_refs_truncated = False

    roots = list(roots_query.select_related("component").order_by("bom_ref")[: max_nodes + 1])
    truncated = root_refs_truncated or len(roots) > max_nodes
    roots = roots[:max_nodes]
    roots_incomplete = bool(root_refs) and len(roots) < min(len(root_refs), max_nodes)
    nodes_by_id = {node.pk: node for node in roots}
    root_ids = [node.pk for node in roots]
    frontier = root_ids
    edges: list[dict[str, int]] = []
    edge_limit = max_nodes * MAX_GRAPH_EDGES_PER_NODE

    for depth in range(max_depth + 1):
        if not frontier:
            break
        if depth == max_depth:
            terminal_edges = (
                ComponentDependency.objects.filter(
                    sbom_document=document,
                    source_id__in=frontier,
                    target__sbom_document=document,
                )
                .order_by("source_id", "target_id")
                .values_list("source_id", "target_id")
                .iterator(chunk_size=500)
            )
            for source_id, target_id in terminal_edges:
                if target_id not in nodes_by_id:
                    truncated = True
                    continue
                if len(edges) >= edge_limit:
                    truncated = True
                    break
                edges.append(
                    {
                        "source_occurrence_id": source_id,
                        "target_occurrence_id": target_id,
                    }
                )
            break

        next_frontier: list[int] = []
        dependency_rows = (
            ComponentDependency.objects.filter(
                sbom_document=document,
                source_id__in=frontier,
                target__sbom_document=document,
            )
            .select_related("source__component", "target__component")
            .order_by("source_id", "target_id")
            .iterator(chunk_size=500)
        )
        for dependency in dependency_rows:
            source_id = dependency.source_id
            target = dependency.target
            if len(edges) >= edge_limit:
                truncated = True
                break
            if target.pk not in nodes_by_id and len(nodes_by_id) >= max_nodes:
                truncated = True
                continue
            if target.pk not in nodes_by_id:
                nodes_by_id[target.pk] = target
                next_frontier.append(target.pk)
            edges.append(
                {
                    "source_occurrence_id": source_id,
                    "target_occurrence_id": target.pk,
                }
            )
        if len(edges) >= edge_limit:
            break
        frontier = next_frontier

    unknown_occurrences = (
        ComponentOccurrence.objects.filter(
            sbom_document=document,
            relationship=ComponentOccurrence.Relationship.UNKNOWN,
        )
        .exclude(pk__in=nodes_by_id)
        .select_related("component")
        .order_by("bom_ref")
    )
    unknown_count = unknown_occurrences.count()
    remaining = max_nodes - len(nodes_by_id)
    for occurrence in unknown_occurrences[:remaining]:
        nodes_by_id[occurrence.pk] = occurrence
    if unknown_count > remaining:
        truncated = True

    return {
        "sbom_document_id": document.pk,
        "scan_run_id": document.scan_run_id,
        "format": document.format,
        "max_depth": max_depth,
        "max_nodes": max_nodes,
        "root_occurrence_ids": root_ids,
        "nodes": [
            _graph_node(node)
            for node in sorted(
                nodes_by_id.values(),
                key=lambda item: (item.component.name.casefold(), item.version, item.pk),
            )
        ],
        "edges": edges,
        "unknown_occurrence_count": unknown_count,
        "truncated": truncated,
        "incomplete": truncated or roots_incomplete or unknown_count > 0,
        "cycle_detected": _contains_cycle(edges),
    }


def _component_identity(occurrence: ComponentOccurrence) -> tuple[str, str]:
    component = occurrence.component
    if component.purl:
        try:
            parsed = PackageURL.from_string(component.purl)
            identity = PackageURL(
                type=parsed.type,
                namespace=parsed.namespace,
                name=parsed.name,
                version=None,
                qualifiers=parsed.qualifiers,
                subpath=parsed.subpath,
            ).to_string()
            return "purl", identity
        except ValueError:
            return "invalid_purl", component.purl.casefold()
    return (
        "name",
        f"{component.ecosystem.casefold()}:{component.name.casefold()}",
    )


def _comparison_item(occurrence: ComponentOccurrence) -> dict[str, Any]:
    return {
        "occurrence_id": occurrence.pk,
        "bom_ref": occurrence.bom_ref,
        "purl": occurrence.component.purl,
        "ecosystem": occurrence.component.ecosystem,
        "name": occurrence.component.name,
        "version": occurrence.version,
        "relationship": occurrence.relationship,
        "scope": occurrence.scope,
    }


def compare_sbom_inventories(
    *,
    before_sbom_document_id: int,
    after_sbom_document_id: int,
    limit: int = 50,
    offset: int = 0,
    actor_id: int | None = None,
) -> dict[str, Any]:
    """Compare two authorized SBOM inventories using deterministic package identities."""
    if before_sbom_document_id == after_sbom_document_id:
        raise ValueError("The SBOM documents must be different.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("Offset must be non-negative.")

    before = _visible_sbom_document(before_sbom_document_id, actor_id)
    after = _visible_sbom_document(after_sbom_document_id, actor_id)

    def grouped_occurrences(
        document: SBOMDocument,
    ) -> dict[tuple[str, str], list[ComponentOccurrence]]:
        groups: dict[tuple[str, str], list[ComponentOccurrence]] = {}
        occurrences = (
            ComponentOccurrence.objects.filter(sbom_document=document)
            .select_related("component")
            .order_by("component__purl", "component__ecosystem", "component__name", "version", "pk")
            .iterator(chunk_size=1000)
        )
        for occurrence in occurrences:
            identity_type, identity = _component_identity(occurrence)
            groups.setdefault((identity_type, identity), []).append(occurrence)
        return groups

    before_groups = grouped_occurrences(before)
    after_groups = grouped_occurrences(after)
    def dependency_identities(
        document: SBOMDocument,
        groups: dict[tuple[str, str], list[ComponentOccurrence]],
    ) -> tuple[set[tuple[str, str]], int]:
        identities: set[tuple[str, str]] = set()
        ambiguous_count = 0
        dependencies = (
            ComponentDependency.objects.filter(
                sbom_document=document,
                source__sbom_document=document,
                target__sbom_document=document,
            )
            .select_related("source__component", "target__component")
            .order_by("source_id", "target_id")
            .iterator(chunk_size=1000)
        )
        for dependency in dependencies:
            source_key = _component_identity(dependency.source)
            target_key = _component_identity(dependency.target)
            if (
                source_key[0] != "purl"
                or target_key[0] != "purl"
                or len(groups[source_key]) != 1
                or len(groups[target_key]) != 1
            ):
                ambiguous_count += 1
                continue
            identities.add((source_key[1], target_key[1]))
        return identities, ambiguous_count

    before_dependencies, before_ambiguous_dependencies = dependency_identities(
        before, before_groups
    )
    after_dependencies, after_ambiguous_dependencies = dependency_identities(after, after_groups)
    changes: list[dict[str, Any]] = []
    counts = {
        "added": 0,
        "removed": 0,
        "updated": 0,
        "relationship_changed": 0,
        "ambiguous": 0,
    }
    ambiguous_relationships = before_ambiguous_dependencies + after_ambiguous_dependencies
    all_identities = sorted(set(before_groups) | set(after_groups))
    for identity_type, identity in all_identities:
        old = before_groups.get((identity_type, identity), [])
        new = after_groups.get((identity_type, identity), [])
        ambiguous_identity = identity_type != "purl"
        if len(old) > 1 or len(new) > 1 or ambiguous_identity:
            changes.append(
                {
                    "kind": "ambiguous",
                    "identity": identity,
                    "identity_type": identity_type,
                    "reason": (
                        "identity_not_unique"
                        if len(old) > 1 or len(new) > 1
                        else "package_url_unavailable_or_invalid"
                    ),
                    "before_count": len(old),
                    "after_count": len(new),
                    "before": [_comparison_item(item) for item in old[:3]],
                    "after": [_comparison_item(item) for item in new[:3]],
                }
            )
            counts["ambiguous"] += 1
            continue

        if not old:
            new_item = new[0]
            changes.append(
                {
                    "kind": "added",
                    "identity": identity,
                    "identity_type": identity_type,
                    "before": None,
                    "after": _comparison_item(new_item),
                    "version_ambiguous": not bool(new_item.version),
                }
            )
            counts["added"] += 1
        elif not new:
            old_item = old[0]
            changes.append(
                {
                    "kind": "removed",
                    "identity": identity,
                    "identity_type": identity_type,
                    "before": _comparison_item(old_item),
                    "after": None,
                    "version_ambiguous": not bool(old_item.version),
                }
            )
            counts["removed"] += 1
        else:
            old_item = old[0]
            new_item = new[0]
            if not old_item.version or not new_item.version:
                changes.append(
                    {
                        "kind": "ambiguous",
                        "identity": identity,
                        "identity_type": identity_type,
                        "reason": "version_unknown",
                        "before_count": 1,
                        "after_count": 1,
                        "before": [_comparison_item(old_item)],
                        "after": [_comparison_item(new_item)],
                    }
                )
                counts["ambiguous"] += 1
                continue

            version_changed = old_item.version != new_item.version
            relationship_changed = old_item.relationship != new_item.relationship
            if version_changed or relationship_changed:
                changes.append(
                    {
                        "kind": "updated" if version_changed else "relationship_changed",
                        "identity": identity,
                        "identity_type": identity_type,
                        "before": _comparison_item(old_item),
                        "after": _comparison_item(new_item),
                        "relationship_changed": relationship_changed,
                    }
                )
                if version_changed:
                    counts["updated"] += 1
                if relationship_changed:
                    counts["relationship_changed"] += 1

    for source_identity, target_identity in sorted(before_dependencies - after_dependencies):
        changes.append(
            {
                "kind": "relationship_changed",
                "identity": f"{source_identity} -> {target_identity}",
                "identity_type": "dependency_edge",
                "reason": "dependency_removed",
                "before": {
                    "source_identity": source_identity,
                    "target_identity": target_identity,
                },
                "after": None,
                "relationship_changed": True,
            }
        )
        counts["relationship_changed"] += 1
    for source_identity, target_identity in sorted(after_dependencies - before_dependencies):
        changes.append(
            {
                "kind": "relationship_changed",
                "identity": f"{source_identity} -> {target_identity}",
                "identity_type": "dependency_edge",
                "reason": "dependency_added",
                "before": None,
                "after": {
                    "source_identity": source_identity,
                    "target_identity": target_identity,
                },
                "relationship_changed": True,
            }
        )
        counts["relationship_changed"] += 1

    changes.sort(key=lambda item: (item["kind"], item["identity_type"], item["identity"]))
    return {
        "before_sbom_document_id": before.pk,
        "after_sbom_document_id": after.pk,
        "counts": counts,
        "ambiguous_relationships": ambiguous_relationships,
        "total": len(changes),
        "limit": limit,
        "offset": offset,
        "items": changes[offset : offset + limit],
    }
