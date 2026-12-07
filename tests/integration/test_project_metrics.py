import asyncio
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.metrics import get_project_metric_trend
from ciclosec.assets.models import (
    Asset,
    Project,
    ProjectGroupGrant,
    ProjectMetricSnapshot,
)
from ciclosec.assets.portfolio import create_project_version, save_project
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import (
    Finding,
    RiskAssessment,
    SecurityPolicy,
    SecurityPolicyEvaluation,
    SecurityPolicyVersion,
    SecurityPolicyViolation,
)
from ciclosec.intelligence.models import Vulnerability
from ciclosec.inventory.models import Component, ComponentOccurrence, SBOMDocument
from ciclosec.scans.models import ScanRun


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_project_metric_trend_does_not_delta_different_calculation_versions() -> None:
    actor = get_user_model().objects.create_user(username="metric-version-reader")
    project = Project.objects.create(name="Calculation version trend")
    now = timezone.now()
    common = {
        "project": project,
        "captured_by": actor,
        "source_fingerprint": "c" * 64,
        "coverage": {},
        "metrics": {},
    }
    ProjectMetricSnapshot.objects.create(
        **common,
        captured_at=now - timedelta(days=1),
        calculation_version="metrics-v1",
    )
    ProjectMetricSnapshot.objects.create(
        **common,
        captured_at=now,
        calculation_version="metrics-v2",
    )

    trend = get_project_metric_trend(actor_id=actor.pk, project_id=project.pk)

    assert trend is not None
    assert trend["latest"]["calculation_version"] == "metrics-v2"
    assert trend["previous"] is None
    assert trend["delta"] is None


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_project_metric_snapshots_are_immutable_scoped_and_comparable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = get_user_model().objects.create_superuser(
        username="metric-admin",
        password="metric-admin-password",
    )
    reader = get_user_model().objects.create_user(
        username="metric-reader",
        password="metric-reader-password",
    )
    reader_group = Group.objects.create(name="metric-readers")
    reader.groups.add(reader_group)
    outsider = get_user_model().objects.create_user(username="metric-outsider")
    project = save_project(
        actor_id=admin.pk,
        name="Metrics project",
        parent_id=None,
        archived=False,
    )
    version = create_project_version(
        actor_id=admin.pk,
        project_id=project.pk,
        name="1.0",
    )
    asset = Asset.objects.create(
        name="metrics-asset",
        kind=Asset.Kind.REPOSITORY,
        project=project,
    )
    Asset.objects.create(
        name="not-yet-scanned",
        kind=Asset.Kind.REPOSITORY,
        project=project,
    )
    scan = ScanRun.objects.create(
        asset=asset,
        project_version=version,
        scanner_name="metrics-fixture",
        status=ScanRun.Status.SUCCEEDED,
    )
    sbom = SBOMDocument.objects.create(
        scan_run=scan,
        format=SBOMDocument.Format.CYCLONEDX,
        format_version="1.6",
        checksum_sha256="a" * 64,
        generated_at=scan.created_at,
        payload={},
    )
    component = Component.objects.create(
        purl="pkg:pypi/metrics-package@1.0",
        ecosystem="pypi",
        name="metrics-package",
    )
    ComponentOccurrence.objects.create(
        sbom_document=sbom,
        component=component,
        bom_ref="metrics-package-1",
        version="1.0",
    )
    vulnerability = Vulnerability.objects.create(canonical_id="CVE-2026-7654")
    finding = Finding.objects.create(
        scan_run=scan,
        asset=asset,
        vulnerability=vulnerability,
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="f" * 64,
        external_id=vulnerability.canonical_id,
        affected_status=Finding.AffectedStatus.CONFIRMED,
    )
    RiskAssessment.objects.create(
        finding=finding,
        score=72,
        level=RiskAssessment.Level.HIGH,
        policy_version="risk-v1",
        factors={"cvss": 7.2},
        explanation="Verified fixture assessment.",
    )
    policy = SecurityPolicy.objects.create(
        name="Metrics policy",
        scope=SecurityPolicy.Scope.GLOBAL,
        created_by=admin,
    )
    policy_version = SecurityPolicyVersion.objects.create(
        policy=policy,
        version=1,
        rules={},
        created_by=admin,
    )
    evaluation = SecurityPolicyEvaluation.objects.create(
        policy_version=policy_version,
        asset=asset,
        scan_run=scan,
        input_sha256="b" * 64,
        outcome=SecurityPolicyEvaluation.Outcome.FAIL,
        execution_status="complete",
        summary={},
    )
    SecurityPolicyViolation.objects.create(
        evaluation=evaluation,
        rule_id="require-review",
        outcome=SecurityPolicyViolation.Outcome.FAIL,
        state=SecurityPolicyViolation.State.TRIGGERED,
        evidence=[],
    )
    ProjectGroupGrant.objects.create(
        project=project,
        group=reader_group,
        can_read=True,
        can_operate=False,
    )
    ConfigurationState.objects.update_or_create(
        pk=1,
        defaults={"overrides": {"access.project_isolation_enabled": True}},
    )

    admin_client = APIClient()
    admin_client.force_authenticate(admin)
    endpoint = f"/api/projects/{project.pk}/metric-snapshots/"
    first_response = admin_client.post(
        endpoint,
        {"confirm": True, "project_version_id": version.pk},
        format="json",
    )
    assert first_response.status_code == 201
    first = first_response.data
    assert first["coverage"]["complete"] is True
    assert first["metrics"]["components"]["occurrences"] == 1
    assert first["metrics"]["vulnerabilities"]["total"] == 1
    assert first["metrics"]["vulnerabilities"]["affected_status"]["confirmed"] == 1
    assert first["metrics"]["risk"]["levels"]["high"] == 1
    assert first["metrics"]["policy_violations"]["states"]["triggered"] == 1

    Finding.objects.filter(pk=finding.pk).update(affected_status=Finding.AffectedStatus.POTENTIAL)
    second_response = admin_client.post(
        endpoint,
        {"confirm": True, "project_version_id": version.pk},
        format="json",
    )
    assert second_response.status_code == 201
    second = second_response.data
    assert first["id"] != second["id"]
    assert first["source_fingerprint"] != second["source_fingerprint"]

    project_snapshot_response = admin_client.post(endpoint, {"confirm": True}, format="json")
    assert project_snapshot_response.status_code == 201
    project_snapshot = project_snapshot_response.data
    assert project_snapshot["coverage"]["enabled_assets"] == 2
    assert project_snapshot["coverage"]["included_assets"] == 1
    assert project_snapshot["coverage"]["complete"] is False

    reader_client = APIClient()
    reader_client.force_authenticate(reader)
    history = reader_client.get(endpoint, {"project_version_id": version.pk})
    assert history.status_code == 200
    assert history.data["total"] == 2
    badge_url = f"/api/projects/{project.pk}/metric-badge/"
    assert APIClient().get(badge_url).status_code in {401, 403}
    badge = reader_client.get(badge_url, {"project_version_id": version.pk})
    assert badge.status_code == 200
    assert badge["Content-Type"].startswith("image/svg+xml")
    assert "private" in badge["Cache-Control"] and "no-store" in badge["Cache-Control"]
    assert b"Vulnerabilidades" in badge.content and b">1</text>" in badge.content
    assert (
        reader_client.post(
            endpoint,
            {"confirm": True, "project_version_id": version.pk},
            format="json",
        ).status_code
        == 403
    )
    outsider_client = APIClient()
    outsider_client.force_authenticate(outsider)
    assert outsider_client.get(endpoint).status_code == 403
    assert outsider_client.get(badge_url).status_code == 403

    comparison = reader_client.get(
        f"/api/projects/{project.pk}/metric-snapshots/compare/",
        {"before_id": first["id"], "after_id": second["id"]},
    )
    assert comparison.status_code == 200, comparison.data
    assert comparison.data["delta"]["vulnerabilities"]["affected_status"]["confirmed"] == -1
    assert comparison.data["delta"]["vulnerabilities"]["affected_status"]["potential"] == 1

    snapshot = ProjectMetricSnapshot.objects.get(pk=first["id"])
    snapshot.metrics = {}
    with pytest.raises(ValueError, match="immutable"):
        snapshot.save(update_fields=["metrics"])
    with pytest.raises(ValueError, match="immutable"):
        snapshot.delete()

    monkeypatch.setenv("CICLOSEC_MCP_READ_USERNAME", reader.username)
    monkeypatch.setenv("CICLOSEC_MCP_READ_PASSWORD", "metric-reader-password")

    async def query_snapshot_tool() -> None:
        from mcp.client import ClientSession
        from mcp.client._memory import InMemoryTransport

        from ciclosec.mcp import server as mcp_server

        async with InMemoryTransport(mcp_server.server) as streams:
            async with ClientSession(*streams) as mcp_client:
                await mcp_client.initialize()
                response = await mcp_client.call_tool(
                    "list_project_metric_snapshots",
                    {"project_id": project.pk, "project_version_id": version.pk},
                )
                assert isinstance(response.structured_content, dict)
                assert response.structured_content["total"] == 2

    asyncio.run(query_snapshot_tool())

    reader_web = Client()
    reader_web.force_login(reader)
    trend_url = f"/trends/?project_id={project.pk}&project_version_id={version.pk}"
    page = reader_web.get(trend_url)
    assert page.status_code == 200
    assert b"Tendencias por proyecto" in page.content
    assert b"Metrics project" in page.content
    assert b"Insignia autenticada (no p\xc3\xbablica)" in page.content
    comparison_page = reader_web.get(
        "/trends/",
        {
            "project_id": project.pk,
            "project_version_id": version.pk,
            "before_id": first["id"],
            "after_id": second["id"],
        },
    )
    assert comparison_page.status_code == 200
    assert b"Diferencia num" in comparison_page.content

    admin_web = Client()
    admin_web.force_login(admin)
    capture_page = admin_web.post(
        "/trends/",
        {
            "project_id": project.pk,
            "project_version_id": version.pk,
            "confirm": "on",
        },
    )
    assert capture_page.status_code == 302
    assert "project_version_id" in capture_page["Location"]
