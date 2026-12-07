"""Access-scoped component impact search through the REST and MCP interfaces."""

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, Project, ProjectVersion
from ciclosec.assets.portfolio import create_project_version, save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import Finding
from ciclosec.intelligence.models import Vulnerability
from ciclosec.inventory.models import Component, ComponentOccurrence, SBOMDocument
from ciclosec.mcp import server as mcp_server
from ciclosec.scans.models import ScanRun


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_impact_search_is_paged_and_scopes_before_counting(monkeypatch) -> None:
    admin = get_user_model().objects.create_superuser(username="impact-admin")
    reader = get_user_model().objects.create_user(
        username="impact-reader", password="impact-reader-password"
    )
    group = Group.objects.create(name="impact-readers")
    reader.groups.add(group)
    projects: dict[str, Project] = {
        name: save_project(actor_id=admin.pk, name=name, parent_id=None, archived=False)
        for name in ("Visible A", "Visible B", "Hidden")
    }
    for name in ("Visible A", "Visible B"):
        set_group_grant(
            actor_id=admin.pk,
            project_id=projects[name].pk,
            group_id=group.pk,
            can_read=True,
            can_operate=False,
            can_export_sbom=False,
        )
    component = Component.objects.create(
        purl="pkg:pypi/flask@2.2.0",
        ecosystem="pypi",
        name="Flask",
    )
    vulnerability_id = "CVE-2026-1111"
    vulnerability = Vulnerability.objects.create(canonical_id=vulnerability_id)

    occurrences: list[ComponentOccurrence] = []
    for index, project_name in enumerate(("Visible A", "Visible B", "Hidden"), start=1):
        project = projects[project_name]
        version: ProjectVersion = create_project_version(
            actor_id=admin.pk, project_id=project.pk, name="1.0"
        )
        asset = Asset.objects.create(
            name=f"impact-asset-{index}",
            kind=Asset.Kind.REPOSITORY,
            project=project,
        )
        scan = ScanRun.objects.create(
            asset=asset,
            project_version=version,
            scanner_name="sbom-import",
            status=ScanRun.Status.PARTIAL,
        )
        document = SBOMDocument.objects.create(
            scan_run=scan,
            format=SBOMDocument.Format.CYCLONEDX,
            format_version="1.5",
            checksum_sha256=str(index) * 64,
            generated_at=timezone.now(),
            payload={},
        )
        occurrence = ComponentOccurrence.objects.create(
            sbom_document=document,
            component=component,
            bom_ref=f"flask-{index}",
            version="2.2.0",
            relationship=ComponentOccurrence.Relationship.DIRECT,
        )
        occurrences.append(occurrence)
        Finding.objects.create(
            scan_run=scan,
            asset=asset,
            component_occurrence=occurrence,
            source=Finding.Source.CONTINUOUS_INTELLIGENCE,
            kind=Finding.Kind.VULNERABILITY,
            fingerprint=f"{index:064x}",
            vulnerability=vulnerability,
            external_id=vulnerability_id,
            package_name="Flask",
            package_version="2.2.0",
            affected_status=Finding.AffectedStatus.CONFIRMED,
        )

    ConfigurationState.objects.update_or_create(
        pk=1,
        defaults={"overrides": {"access.project_isolation_enabled": True}},
    )
    client = APIClient()
    client.force_authenticate(reader)
    response = client.get(
        "/api/inventory/impact/",
        {"purl": "pkg:pypi/flask", "vulnerability": vulnerability_id, "limit": 1},
    )

    assert response.status_code == 200
    assert response.data["total"] == 2
    assert response.data["limit"] == 1
    assert response.data["items"][0]["project_id"] in {
        projects["Visible A"].pk,
        projects["Visible B"].pk,
    }
    assert response.data["items"][0]["vulnerabilities"][0]["canonical_id"] == vulnerability_id
    assert client.get("/api/inventory/impact/").status_code == 400

    monkeypatch.setenv("CICLOSEC_MCP_READ_USERNAME", reader.username)
    monkeypatch.setenv("CICLOSEC_MCP_READ_PASSWORD", "impact-reader-password")
    mcp_result = mcp_server.search_component_impact(
        name="Flask",
        vulnerability=vulnerability_id,
        limit=10,
    )
    assert mcp_result.total == 2
    assert {item.project_id for item in mcp_result.items} == {
        projects["Visible A"].pk,
        projects["Visible B"].pk,
    }
    assert len(occurrences) == 3


@pytest.mark.django_db
def test_impact_search_pages_one_result_from_100000_occurrences() -> None:
    admin = get_user_model().objects.create_superuser(username="impact-load-admin")
    asset = Asset.objects.create(name="impact-load-asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="sbom-import",
        status=ScanRun.Status.PARTIAL,
    )
    document = SBOMDocument.objects.create(
        scan_run=scan,
        format=SBOMDocument.Format.CYCLONEDX,
        format_version="1.7",
        checksum_sha256="d" * 64,
        generated_at=timezone.now(),
        payload={},
    )
    component = Component.objects.create(
        purl="pkg:pypi/flask@2.2.0",
        ecosystem="pypi",
        name="Flask",
    )
    for batch_start in range(0, 100_000, 1_000):
        ComponentOccurrence.objects.bulk_create(
            [
                ComponentOccurrence(
                    sbom_document=document,
                    component=component,
                    bom_ref=f"flask-{index}",
                    version="2.2.0",
                )
                for index in range(batch_start, batch_start + 1_000)
            ],
            batch_size=1_000,
        )

    client = APIClient()
    client.force_authenticate(admin)
    with CaptureQueriesContext(connection) as queries:
        response = client.get(
            "/api/inventory/impact/",
            {"name": "Flask", "limit": 1},
        )

    assert response.status_code == 200
    assert response.data["total"] == 100_000
    assert len(response.data["items"]) == 1
    assert any(
        "componentoccurrence" in query["sql"].lower()
        and "limit 1" in query["sql"].lower()
        for query in queries
    )
