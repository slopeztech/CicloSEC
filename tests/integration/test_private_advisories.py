import asyncio

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import Client
from django.utils import timezone
from mcp.client import ClientSession
from mcp.client._memory import InMemoryTransport
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, Project
from ciclosec.assets.portfolio import save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import Finding
from ciclosec.findings.services import reevaluate_findings
from ciclosec.intelligence.models import Vulnerability
from ciclosec.inventory.models import Component, ComponentOccurrence, SBOMDocument
from ciclosec.scans.models import ScanRun


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_private_advisories_select_default_or_requested_project() -> None:
    admin = get_user_model().objects.create_superuser(username="advisory-selection-admin")
    client = Client()
    client.force_login(admin)

    empty = client.get("/private-advisories/")
    assert empty.status_code == 200
    assert empty.context["selected_project"] is None

    first = Project.objects.create(name="A project")
    second = Project.objects.create(name="B project")
    for query in ({}, {"project_id": ""}):
        response = client.get("/private-advisories/", query)
        assert response.status_code == 200
        assert response.context["selected_project"] == first

    selected = client.get("/private-advisories/", {"project_id": second.pk})
    assert selected.status_code == 200
    assert selected.context["selected_project"] == second
    assert client.get("/private-advisories/", {"project_id": "invalid"}).status_code == 400
    assert client.get("/private-advisories/", {"project_id": "9" * 5000}).status_code == 400
    assert client.get("/private-advisories/", {"project_id": "999999"}).status_code == 404

    missing_fields = client.post("/private-advisories/", {})
    assert missing_fields.status_code == 400
    assert missing_fields.context["selected_project"] == first


def _create_private_advisory_finding(
    *,
    project: Project,
    vulnerability: Vulnerability,
    index: int,
) -> Finding:
    asset = Asset.objects.create(
        name=f"private-advisory-asset-{index}",
        kind=Asset.Kind.REPOSITORY,
        project=project,
    )
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="private-advisory-test",
        status=ScanRun.Status.SUCCEEDED,
    )
    sbom = SBOMDocument.objects.create(
        scan_run=scan,
        format=SBOMDocument.Format.CYCLONEDX,
        format_version="1.6",
        checksum_sha256=str(index) * 64,
        generated_at=timezone.now(),
        payload={},
    )
    component, _created = Component.objects.get_or_create(
        purl=f"pkg:pypi/example-lib@1.{index}",
        defaults={"ecosystem": "pypi", "name": "example-lib"},
    )
    occurrence = ComponentOccurrence.objects.create(
        sbom_document=sbom,
        component=component,
        bom_ref=f"private-advisory-component-{index}",
        version=f"1.{index}",
    )
    return Finding.objects.create(
        scan_run=scan,
        asset=asset,
        component_occurrence=occurrence,
        vulnerability=vulnerability,
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint=str(index) * 64,
        external_id=vulnerability.canonical_id,
        package_name="example-lib",
        package_version=f"1.{index}",
    )


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_private_advisories_are_project_scoped_and_revision_history_is_immutable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.findings.tasks import reevaluate_findings_task

    reevaluation_dispatches: list[bool] = []
    monkeypatch.setattr(
        reevaluate_findings_task,
        "delay",
        lambda: reevaluation_dispatches.append(True),
    )
    admin = get_user_model().objects.create_superuser(username="private-advisory-admin")
    editor = get_user_model().objects.create_user(username="private-advisory-editor")
    reader = get_user_model().objects.create_user(username="private-advisory-reader")
    outsider = get_user_model().objects.create_user(username="private-advisory-outsider")
    editor_group = Group.objects.create(name="private-advisory-editors")
    reader_group = Group.objects.create(name="private-advisory-readers")
    outsider_group = Group.objects.create(name="private-advisory-outsiders")
    editor.groups.add(editor_group)
    reader.groups.add(reader_group)
    outsider.groups.add(outsider_group)
    project = save_project(
        actor_id=admin.pk,
        name="Private advisory project",
        parent_id=None,
        archived=False,
    )
    other_project = save_project(
        actor_id=admin.pk,
        name="Other private advisory project",
        parent_id=None,
        archived=False,
    )
    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=editor_group.pk,
        can_read=True,
        can_operate=True,
        can_export_sbom=False,
    )
    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=reader_group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    set_group_grant(
        actor_id=admin.pk,
        project_id=other_project.pk,
        group_id=outsider_group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    public_vulnerability = Vulnerability.objects.create(canonical_id="CVE-2026-12345")
    ConfigurationState.objects.update_or_create(
        pk=1,
        defaults={"overrides": {"access.project_isolation_enabled": True}},
    )

    editor_client = APIClient()
    editor_client.force_authenticate(editor)
    created = editor_client.post(
        "/api/intelligence/private-advisories/",
        {
            "confirm": True,
            "project_id": project.pk,
            "advisory_id": "ORG-2026-001",
            "title": "Private package issue",
            "description": "A verified issue affecting one project package.",
            "severity": "high",
            "ecosystem": "PyPI",
            "package_name": "example-lib",
            "affected_versions": ["1.0", "1.1"],
            "fixed_version": "1.2",
            "status": "draft",
            "change_reason": "Initial triage from a private vendor notice.",
            "related_vulnerability_id": public_vulnerability.pk,
        },
        format="json",
    )
    assert created.status_code == 201
    advisory_id = created.data["id"]
    assert created.data["current_revision"]["version"] == 1
    assert created.data["current_revision"]["status"] == "draft"

    revision = editor_client.post(
        f"/api/intelligence/private-advisories/{advisory_id}/revisions/?project_id={project.pk}",
        {
            "confirm": True,
            "title": "Private package issue",
            "description": "Reviewed and published for this project only.",
            "severity": "critical",
            "ecosystem": "PyPI",
            "package_name": "example-lib",
            "affected_versions": ["1.0", "1.1", "1.2"],
            "affected_scope_complete": True,
            "fixed_version": "1.3",
            "status": "published",
            "change_reason": "Vendor confirmed the affected release range.",
            "related_vulnerability_id": public_vulnerability.pk,
        },
        format="json",
    )
    assert revision.status_code == 201
    assert revision.data["current_revision"]["version"] == 2
    assert revision.data["current_revision"]["action"] == "published"
    assert len(reevaluation_dispatches) == 1

    private_finding = _create_private_advisory_finding(
        project=project,
        vulnerability=public_vulnerability,
        index=1,
    )
    other_project_finding = _create_private_advisory_finding(
        project=other_project,
        vulnerability=public_vulnerability,
        index=1,
    )
    assert reevaluate_findings() == 2
    private_finding.refresh_from_db()
    other_project_finding.refresh_from_db()
    assert private_finding.affected_status == Finding.AffectedStatus.CONFIRMED
    assert other_project_finding.affected_status == Finding.AffectedStatus.PENDING_VERIFICATION
    private_evidence = private_finding.evidence["correlation"]["evidence"]
    assert any(
        evidence["provider"] == "private_project"
        and evidence["advisory_id"] == "ORG-2026-001"
        for evidence in private_evidence
    )

    private_draft = editor_client.post(
        "/api/intelligence/private-advisories/",
        {
            "confirm": True,
            "project_id": project.pk,
            "advisory_id": "ORG-2026-DRAFT",
            "title": "Unpublished advisory",
            "description": "Internal working note.",
            "severity": "low",
            "ecosystem": "PyPI",
            "package_name": "example-lib",
            "affected_versions": [],
            "fixed_version": "",
            "status": "draft",
            "change_reason": "Record an early unverified signal.",
        },
        format="json",
    )
    assert private_draft.status_code == 201
    assert private_draft.data["current_revision"]["affected_scope_complete"] is False
    invalid_complete_scope = editor_client.post(
        "/api/intelligence/private-advisories/",
        {
            "confirm": True,
            "project_id": project.pk,
            "advisory_id": "ORG-2026-EMPTY-COMPLETE",
            "title": "Incomplete scope",
            "description": "A complete scope cannot be empty.",
            "severity": "low",
            "ecosystem": "PyPI",
            "package_name": "example-lib",
            "affected_versions": [],
            "affected_scope_complete": True,
            "fixed_version": "",
            "status": "draft",
            "change_reason": "Reject a contradictory completeness declaration.",
        },
        format="json",
    )
    assert invalid_complete_scope.status_code == 400

    reader_client = APIClient()
    reader_client.force_authenticate(reader)
    listed = reader_client.get(
        "/api/intelligence/private-advisories/",
        {"project_id": project.pk},
    )
    assert listed.status_code == 200
    assert listed.data["total"] == 1
    item = listed.data["items"][0]
    assert item["advisory_id"] == "ORG-2026-001"
    assert item["current_revision"]["version"] == 2
    assert item["current_revision"]["description"] == (
        "Reviewed and published for this project only."
    )
    assert reader_client.post(
        f"/api/intelligence/private-advisories/{advisory_id}/revisions/?project_id={project.pk}",
        {
            "confirm": True,
            "title": "Unauthorized revision",
            "description": "",
            "severity": "high",
            "ecosystem": "PyPI",
            "package_name": "example-lib",
            "affected_versions": ["1.0"],
            "fixed_version": "",
            "status": "published",
            "change_reason": "This user is read-only.",
        },
        format="json",
    ).status_code == 403
    details = reader_client.get(
        f"/api/intelligence/private-advisories/{advisory_id}/",
        {"project_id": project.pk},
    )
    assert [entry["version"] for entry in details.data["revisions"]] == [2]
    editor_details = editor_client.get(
        f"/api/intelligence/private-advisories/{advisory_id}/",
        {"project_id": project.pk},
    )
    assert [entry["version"] for entry in editor_details.data["revisions"]] == [1, 2]
    assert editor_details.data["revisions"][0]["description"] == (
        "A verified issue affecting one project package."
    )

    reader.set_password("private-advisory-mcp-password")
    reader.save(update_fields=["password"])
    monkeypatch.setenv("CICLOSEC_MCP_READ_USERNAME", reader.username)
    monkeypatch.setenv("CICLOSEC_MCP_READ_PASSWORD", "private-advisory-mcp-password")
    from ciclosec.mcp import server as mcp_server

    async def query_private_advisories() -> None:
        async with InMemoryTransport(mcp_server.server) as streams:
            async with ClientSession(*streams) as mcp_client:
                await mcp_client.initialize()
                response = await mcp_client.call_tool(
                    "list_private_advisories",
                    {"project_id": project.pk, "limit": 50, "offset": 0},
                )
                mcp_result = response.structured_content
                assert isinstance(mcp_result, dict)
                items = mcp_result.get("items")
                assert isinstance(items, list) and items
                first_item = items[0]
                assert isinstance(first_item, dict)
                current_revision = first_item.get("current_revision")
                assert isinstance(current_revision, dict)
                assert current_revision.get("status") == "published"
                assert current_revision.get("affected_scope_complete") is True

    asyncio.run(query_private_advisories())

    web_client = Client()
    web_client.force_login(editor)
    web_page = web_client.get("/private-advisories/", {"project_id": project.pk})
    assert web_page.status_code == 200
    assert b"ORG-2026-001" in web_page.content
    assert b"ORG-2026-DRAFT" in web_page.content
    reader_web_client = Client()
    reader_web_client.force_login(reader)
    default_reader_page = reader_web_client.get("/private-advisories/")
    assert default_reader_page.status_code == 200
    assert default_reader_page.context["selected_project"] == project
    reader_web_page = reader_web_client.get(
        "/private-advisories/", {"project_id": project.pk}
    )
    assert reader_web_page.status_code == 200
    assert b"ORG-2026-001" in reader_web_page.content
    assert b"ORG-2026-DRAFT" not in reader_web_page.content
    web_created = web_client.post(
        "/private-advisories/",
        {
            "project_id": project.pk,
            "advisory_id": "ORG-2026-003",
            "title": "Another private issue",
            "description": "Entered through the project interface.",
            "severity": "medium",
            "ecosystem": "npm",
            "package_name": "example-ui",
            "package_purl": "",
            "affected_versions_text": "1.0.0\n1.1.0",
            "affected_scope_complete": "on",
            "fixed_version": "1.2.0",
            "status": "published",
            "change_reason": "Confirmed using the user interface.",
            "related_vulnerability_id": "",
            "confirm": "on",
        },
    )
    assert web_created.status_code == 302
    assert len(reevaluation_dispatches) == 2
    assert b"ORG-2026-003" in web_client.get(
        "/private-advisories/", {"project_id": project.pk}
    ).content

    outsider_client = APIClient()
    outsider_client.force_authenticate(outsider)
    assert outsider_client.get(
        "/api/intelligence/private-advisories/",
        {"project_id": project.pk},
    ).status_code == 403
    assert reader_client.get(
        "/api/intelligence/private-advisories/",
        {"project_id": other_project.pk},
    ).status_code == 403
    assert Project.objects.filter(pk=project.pk).exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_private_advisories_require_operator_without_project_isolation() -> None:
    admin = get_user_model().objects.create_superuser(username="legacy-private-advisory-admin")
    regular = get_user_model().objects.create_user(username="legacy-private-advisory-user")
    project = save_project(
        actor_id=admin.pk,
        name="Legacy private advisory project",
        parent_id=None,
        archived=False,
    )
    client = APIClient()
    client.force_authenticate(regular)
    response = client.post(
        "/api/intelligence/private-advisories/",
        {
            "confirm": True,
            "project_id": project.pk,
            "advisory_id": "ORG-2026-002",
            "title": "Private issue",
            "description": "Private description.",
            "severity": "medium",
            "ecosystem": "npm",
            "package_name": "example",
            "affected_versions": ["1.0.0"],
            "fixed_version": "",
            "status": "published",
            "change_reason": "Initial private report.",
        },
        format="json",
    )
    assert response.status_code == 403

