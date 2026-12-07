"""Access-scoped SBOM graph and comparison through REST and MCP."""

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, Project
from ciclosec.assets.portfolio import save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.inventory.models import (
    Component,
    ComponentDependency,
    ComponentOccurrence,
    SBOMDocument,
)
from ciclosec.inventory.services import compare_sbom_inventories
from ciclosec.mcp import server as mcp_server
from ciclosec.scans.models import ScanRun


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_bounded_graph_and_deterministic_comparison_are_project_scoped(monkeypatch) -> None:
    admin = get_user_model().objects.create_superuser(username="sbom-admin")
    reader = get_user_model().objects.create_user(
        username="sbom-reader", password="sbom-reader-password"
    )
    group = Group.objects.create(name="sbom-readers")
    reader.groups.add(group)
    visible_project: Project = save_project(
        actor_id=admin.pk, name="Visible SBOM", parent_id=None, archived=False
    )
    hidden_project: Project = save_project(
        actor_id=admin.pk, name="Hidden SBOM", parent_id=None, archived=False
    )
    set_group_grant(
        actor_id=admin.pk,
        project_id=visible_project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    visible_asset = Asset.objects.create(
        name="visible-sbom-asset",
        kind=Asset.Kind.REPOSITORY,
        project=visible_project,
    )
    hidden_asset = Asset.objects.create(
        name="hidden-sbom-asset",
        kind=Asset.Kind.REPOSITORY,
        project=hidden_project,
    )

    def create_document(asset: Asset, suffix: str) -> SBOMDocument:
        scan = ScanRun.objects.create(
            asset=asset,
            scanner_name="sbom-import",
            status=ScanRun.Status.PARTIAL,
        )
        return SBOMDocument.objects.create(
            scan_run=scan,
            format=SBOMDocument.Format.CYCLONEDX,
            format_version="1.7",
            checksum_sha256=suffix * 64,
            generated_at=timezone.now(),
            root_component_refs=["flask"],
            payload={},
        )

    before = create_document(visible_asset, "a")
    after = create_document(visible_asset, "b")
    hidden = create_document(hidden_asset, "c")

    flask_v1 = Component.objects.create(
        purl="pkg:pypi/flask@1.0",
        ecosystem="pypi",
        name="Flask",
    )
    flask_v2 = Component.objects.create(
        purl="pkg:pypi/flask@2.0",
        ecosystem="pypi",
        name="Flask",
    )
    werkzeug = Component.objects.create(
        purl="pkg:pypi/werkzeug@1.0",
        ecosystem="pypi",
        name="Werkzeug",
    )
    old_package = Component.objects.create(
        purl="pkg:pypi/old-package@1.0",
        ecosystem="pypi",
        name="old-package",
    )
    new_package = Component.objects.create(
        purl="pkg:pypi/new-package@1.0",
        ecosystem="pypi",
        name="new-package",
    )
    unknown_component = Component.objects.create(
        ecosystem="unknown",
        name="unknown-component",
    )
    before_flask = ComponentOccurrence.objects.create(
        sbom_document=before,
        component=flask_v1,
        bom_ref="flask",
        version="1.0",
        relationship=ComponentOccurrence.Relationship.DIRECT,
    )
    before_werkzeug = ComponentOccurrence.objects.create(
        sbom_document=before,
        component=werkzeug,
        bom_ref="werkzeug",
        version="1.0",
        relationship=ComponentOccurrence.Relationship.TRANSITIVE,
    )
    ComponentDependency.objects.create(
        sbom_document=before, source=before_flask, target=before_werkzeug
    )
    ComponentDependency.objects.create(
        sbom_document=before, source=before_werkzeug, target=before_flask
    )
    ComponentOccurrence.objects.create(
        sbom_document=before,
        component=old_package,
        bom_ref="old",
        version="1.0",
        relationship=ComponentOccurrence.Relationship.UNKNOWN,
    )
    after_werkzeug = ComponentOccurrence.objects.create(
        sbom_document=after,
        component=werkzeug,
        bom_ref="werkzeug",
        version="1.0",
        relationship=ComponentOccurrence.Relationship.TRANSITIVE,
    )
    ComponentOccurrence.objects.create(
        sbom_document=before,
        component=unknown_component,
        bom_ref="unknown",
        version="",
        relationship=ComponentOccurrence.Relationship.UNKNOWN,
    )
    ComponentOccurrence.objects.create(
        sbom_document=after,
        component=flask_v2,
        bom_ref="flask",
        version="2.0",
        relationship=ComponentOccurrence.Relationship.TRANSITIVE,
    )
    ComponentOccurrence.objects.create(
        sbom_document=after,
        component=new_package,
        bom_ref="new",
        version="1.0",
        relationship=ComponentOccurrence.Relationship.UNKNOWN,
    )
    after_flask = ComponentOccurrence.objects.get(
        sbom_document=after,
        bom_ref="flask",
    )
    ComponentDependency.objects.create(
        sbom_document=after,
        source=after_werkzeug,
        target=after_flask,
    )
    ComponentOccurrence.objects.create(
        sbom_document=hidden,
        component=flask_v1,
        bom_ref="flask",
        version="1.0",
        relationship=ComponentOccurrence.Relationship.DIRECT,
    )

    ConfigurationState.objects.update_or_create(
        pk=1,
        defaults={"overrides": {"access.project_isolation_enabled": True}},
    )
    client = APIClient()
    client.force_authenticate(reader)

    graph_response = client.get(
        "/api/inventory/graph/",
        {"sbom_document_id": before.pk, "max_depth": 4, "max_nodes": 10},
    )
    assert graph_response.status_code == 200
    assert graph_response.data["cycle_detected"] is True
    assert graph_response.data["unknown_occurrence_count"] == 2
    assert graph_response.data["truncated"] is False
    assert client.get(
        "/api/inventory/graph/",
        {"sbom_document_id": hidden.pk},
    ).status_code == 400
    depth_limited = client.get(
        "/api/inventory/graph/",
        {"sbom_document_id": before.pk, "max_depth": 0, "max_nodes": 10},
    )
    assert depth_limited.status_code == 200
    assert depth_limited.data["truncated"] is True
    comparison_response = client.get(
        "/api/inventory/compare/",
        {
            "before_sbom_document_id": before.pk,
            "after_sbom_document_id": after.pk,
            "limit": 2,
        },
    )
    assert comparison_response.status_code == 200
    assert comparison_response.data["total"] == 5
    assert comparison_response.data["counts"]["relationship_changed"] == 2
    assert comparison_response.data["ambiguous_relationships"] == 0
    assert len(comparison_response.data["items"]) == 2
    assert client.get(
        "/api/inventory/compare/",
        {
            "before_sbom_document_id": before.pk,
            "after_sbom_document_id": hidden.pk,
        },
    ).status_code == 400

    comparison = compare_sbom_inventories(
        before_sbom_document_id=before.pk,
        after_sbom_document_id=after.pk,
        limit=10,
        actor_id=reader.pk,
    )
    assert comparison["counts"] == {
        "added": 1,
        "removed": 1,
        "updated": 1,
        "relationship_changed": 2,
        "ambiguous": 1,
    }
    assert comparison["total"] == 5

    monkeypatch.setenv("CICLOSEC_MCP_READ_USERNAME", reader.username)
    monkeypatch.setenv("CICLOSEC_MCP_READ_PASSWORD", "sbom-reader-password")
    mcp_graph = mcp_server.get_sbom_dependency_graph(
        sbom_document_id=before.pk,
        max_depth=4,
        max_nodes=10,
    )
    assert mcp_graph.cycle_detected is True
    mcp_comparison = mcp_server.compare_sbom_inventories(
        before_sbom_document_id=before.pk,
        after_sbom_document_id=after.pk,
        limit=10,
    )
    assert mcp_comparison.counts.updated == 1
    assert mcp_comparison.counts.relationship_changed == 2
