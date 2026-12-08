"""Versioned policy evaluation, exceptions, and the CI compliance contract."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.db import close_old_connections, connection
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.ci_identities import create_ci_identity
from ciclosec.assets.models import Asset, ProjectTag
from ciclosec.assets.portfolio import save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.findings import policies
from ciclosec.findings.models import (
    Finding,
    PolicyViolationReview,
    PolicyViolationReviewEvent,
    SecurityPolicyEvaluation,
    SecurityPolicyViolation,
)
from ciclosec.findings.tasks import evaluate_security_policy_scan_task
from ciclosec.intelligence.models import AdvisoryRecord, IntelligenceSource, Vulnerability
from ciclosec.inventory.models import SBOMDocument
from ciclosec.inventory.sbom import ingest_sbom
from ciclosec.notifications.models import NotificationEvent, NotificationRoute
from ciclosec.scanners.tasks import _run_scan
from ciclosec.scans.models import ScanRun

FIXTURES = Path(__file__).parents[1] / "fixtures" / "sbom"


def _scan(*, admin, name: str, status: str = ScanRun.Status.SUCCEEDED):
    project = save_project(actor_id=admin.pk, name=name, parent_id=None, archived=False)
    asset = Asset.objects.create(
        name=f"{name}-asset", kind=Asset.Kind.REPOSITORY, project=project
    )
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="fixture-scanner", status=status
    )
    return project, asset, scan


def _severity_rules(minimum: str = "high") -> dict[str, object]:
    return {
        "rules": [{
            "id": "severity-gate",
            "type": "severity_threshold",
            "minimum": minimum,
            "outcome": "fail",
            "on_unknown": "unknown",
        }]
    }


@pytest.mark.django_db
def test_policy_versions_are_deterministic_and_unknown_is_not_a_pass() -> None:
    admin = get_user_model().objects.create_superuser(username="policy-admin")
    project, asset, scan = _scan(admin=admin, name="policy-project")
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="a" * 64,
        external_id="CVE-2026-1234",
        package_name="sample-package",
        severity="HIGH",
    )
    policy, version_one = policies.create_policy(
        actor_id=admin.pk,
        name="Severity baseline",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )

    first = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert NotificationEvent.objects.filter(
        event_type=NotificationRoute.EventType.POLICY_VIOLATION,
        project_id=project.pk,
        severity=NotificationEvent.Severity.HIGH,
    ).count() == 1
    repeated = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert NotificationEvent.objects.filter(
        event_type=NotificationRoute.EventType.POLICY_VIOLATION,
        project_id=project.pk,
    ).count() == 1
    assert first["outcome"] == "fail"
    assert first["input_sha256"] == repeated["input_sha256"]
    assert first["items"][0]["id"] == repeated["items"][0]["id"]
    assert first["items"][0]["policy_version"] == version_one.version

    version_two = policies.create_policy_version(
        actor_id=admin.pk, policy_id=policy.pk, rules=_severity_rules("critical")
    )
    changed = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert changed["outcome"] == "pass"
    assert changed["items"][0]["policy_version"] == version_two.version

    unknown_policy, _ = policies.create_policy(
        actor_id=admin.pk,
        name="License evidence required",
        scope="global",
        rules={
            "rules": [{
                "id": "known-license-only",
                "type": "license_deny",
                "identifiers": ["GPL-3.0-only"],
                "outcome": "fail",
            }]
        },
    )
    unknown = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    license_result = next(
        item for item in unknown["items"] if item["policy_id"] == unknown_policy.pk
    )
    assert license_result["outcome"] == "unknown"
    assert license_result["execution_status"] == "complete"


@pytest.mark.django_db
def test_tag_scoped_policy_applies_only_to_assets_in_tagged_projects() -> None:
    admin = get_user_model().objects.create_superuser(username="tag-policy-admin")
    project, asset, scan = _scan(admin=admin, name="tagged-policy-project")
    _, other_asset, other_scan = _scan(admin=admin, name="untagged-policy-project")
    tag = ProjectTag.objects.create(name="production")
    tag.projects.add(project)
    policy, _ = policies.create_policy(
        actor_id=admin.pk,
        name="Production policy",
        scope="tag",
        tag_id=tag.pk,
        rules=_severity_rules(),
    )

    tagged = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    untagged = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=other_asset.pk, scan_run_id=other_scan.pk
    )

    assert tagged["policy_count"] == 1
    assert tagged["items"][0]["policy_id"] == policy.pk
    assert untagged["policy_count"] == 0
    assert untagged["outcome"] == "unknown"


@pytest.mark.django_db
def test_component_exception_is_expiring_and_scoped_to_its_policy_version() -> None:
    admin = get_user_model().objects.create_superuser(username="exception-admin")
    project, asset, scan = _scan(admin=admin, name="exception-project")
    payload = json.loads(
        (FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8")
    )
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)
    policy, version_one = policies.create_policy(
        actor_id=admin.pk,
        name="Block Flask",
        scope="project",
        project_id=project.pk,
        rules={
            "rules": [{
                "id": "blocked-flask",
                "type": "component_deny",
                "purls": ["pkg:pypi/flask@2.2.0"],
                "outcome": "fail",
            }]
        },
    )
    baseline = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert baseline["outcome"] == "fail"

    exception = policies.create_policy_exception(
        actor_id=admin.pk,
        policy_version_id=version_one.pk,
        rule_id="blocked-flask",
        scope="component",
        project_id=project.pk,
        component_purl="pkg:pypi/flask@2.2.0",
        reason="Temporary vendor compatibility window",
        expires_at=timezone.now() + timedelta(days=2),
    )
    excepted = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert excepted["outcome"] == "pass"
    assert excepted["input_sha256"] != baseline["input_sha256"]

    exception.expires_at = timezone.now() - timedelta(seconds=1)
    exception.save(update_fields=["expires_at"])
    expired = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert expired["outcome"] == "fail"

    policies.create_policy_version(
        actor_id=admin.pk,
        policy_id=policy.pk,
        rules={
            "rules": [{
                "id": "blocked-flask",
                "type": "component_deny",
                "purls": ["pkg:pypi/flask@2.2.0"],
                "outcome": "fail",
            }]
        },
    )
    next_version = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert next_version["outcome"] == "fail"


@pytest.mark.django_db
def test_fresh_kev_and_epss_evidence_triggers_their_policy_rules() -> None:
    admin = get_user_model().objects.create_superuser(username="intelligence-policy-admin")
    project, asset, scan = _scan(admin=admin, name="intelligence-policy-project")
    vulnerability = Vulnerability.objects.create(canonical_id="CVE-2026-7654")
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="d" * 64,
        external_id="CVE-2026-7654",
        severity="high",
        vulnerability=vulnerability,
    )
    for provider in (AdvisoryRecord.Provider.CISA_KEV, AdvisoryRecord.Provider.EPSS):
        IntelligenceSource.objects.create(
            provider=provider,
            status=IntelligenceSource.Status.CURRENT,
        )
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.CISA_KEV,
        external_id="CVE-2026-7654",
    )
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.EPSS,
        external_id="CVE-2026-7654",
        raw_record={"epss": 0.91},
    )
    policy, _ = policies.create_policy(
        actor_id=admin.pk,
        name="Threat intelligence gate",
        scope="project",
        project_id=project.pk,
        rules={
            "rules": [
                {"id": "kev-gate", "type": "kev", "outcome": "fail"},
                {
                    "id": "epss-gate",
                    "type": "epss_threshold",
                    "threshold": 0.9,
                    "outcome": "fail",
                },
            ]
        },
    )

    result = policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    assert result["outcome"] == "fail"
    assert {item["policy_id"] for item in result["items"]} == {policy.pk}
    assert {item["outcome"] for item in result["items"]} == {"fail"}


@pytest.mark.django_db
def test_completed_scan_dispatches_policy_evaluation_and_task_evaluates(monkeypatch) -> None:
    admin = get_user_model().objects.create_superuser(username="policy-task-admin")
    project, asset, scan = _scan(
        admin=admin, name="policy-task-project", status=ScanRun.Status.RUNNING
    )
    policies.create_policy(
        actor_id=admin.pk,
        name="Worker policy",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )
    dispatched: list[int] = []
    monkeypatch.setattr(evaluate_security_policy_scan_task, "delay", dispatched.append)

    def finish_scan(_scan_run_id: int) -> ScanRun:
        scan.status = ScanRun.Status.SUCCEEDED
        scan.save(update_fields=["status"])
        return scan

    _run_scan(SimpleNamespace(), scan.pk, finish_scan)
    assert dispatched == [scan.pk]
    result = evaluate_security_policy_scan_task.run(scan.pk)
    assert result["scan_run_id"] == scan.pk
    assert result["outcome"] == "pass"


@pytest.mark.django_db(transaction=True)
def test_concurrent_policy_evaluations_are_idempotent() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent evaluation locking requires PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="concurrent-policy-admin")
    project, asset, scan = _scan(admin=admin, name="concurrent-policy-project")
    policies.create_policy(
        actor_id=admin.pk,
        name="Concurrent policy",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )
    barrier = Barrier(2)

    def evaluate() -> dict[str, object]:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return policies.evaluate_scan_policies(
                actor_id=admin.pk,
                asset_id=asset.pk,
                scan_run_id=scan.pk,
                permission="operate",
            )
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _index: evaluate(), range(2)))

    assert results[0]["items"][0]["id"] == results[1]["items"][0]["id"]
    assert SecurityPolicyEvaluation.objects.filter(scan_run=scan).count() == 1


@pytest.mark.django_db
def test_ci_policy_gate_requires_dedicated_permission_and_explicit_fail_criteria() -> None:
    admin = get_user_model().objects.create_superuser(username="ci-policy-admin")
    project, asset, scan = _scan(admin=admin, name="ci-policy-project")
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="b" * 64,
        external_id="CVE-2026-5678",
        package_name="ci-package",
        severity="critical",
    )
    policies.create_policy(
        actor_id=admin.pk,
        name="CI severity gate",
        scope="global",
        rules=_severity_rules(),
    )
    _, token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="ci-policy-check",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_export_sbom=False,
        can_evaluate_policy=True,
    )
    _, unauthorized_token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="ci-no-policy-check",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True,
        can_export_sbom=False,
    )
    client = APIClient()
    url = f"/api/ci/projects/{project.pk}/policy-evaluations/"
    body = {"asset_id": asset.pk, "scan_run_id": scan.pk, "fail_on": ["fail"]}
    result = client.post(
        url, body, format="json", HTTP_AUTHORIZATION=f"Bearer {token}"
    )
    assert result.status_code == 200
    assert result.data["outcome"] == "fail"
    assert result.data["compliance_failed"] is True
    assert result.data["technical_error"] is None
    assert result.data["exit_code"] == 1
    assert client.post(
        url,
        {"asset_id": asset.pk, "scan_run_id": scan.pk},
        format="json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    ).status_code == 400
    assert client.post(
        url, body, format="json", HTTP_AUTHORIZATION=f"Bearer {unauthorized_token}"
    ).status_code == 403


@pytest.mark.django_db
def test_policy_review_page_is_authenticated_and_shows_evaluation_outcome() -> None:
    admin = get_user_model().objects.create_superuser(username="policy-ui-admin")
    project, asset, scan = _scan(admin=admin, name="policy-ui-project")
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="2" * 64,
        external_id="CVE-2026-1111",
        package_name="ui-package",
        severity="critical",
    )
    policies.create_policy(
        actor_id=admin.pk,
        name="UI policy",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )
    client = Client()
    assert client.get("/policies/").status_code == 302
    client.force_login(admin)
    page = client.get("/policies/")
    assert page.status_code == 200
    evaluated = client.post("/policies/", {"scan_run_id": scan.pk})
    assert evaluated.status_code == 302
    page = client.get("/policies/")
    assert b"Fallido" in page.content
    violation = SecurityPolicyViolation.objects.get(evaluation__asset=asset)
    review_response = client.post(
        "/policies/",
        {
            "violation_id": violation.pk,
            "status": "accepted_risk",
            "justification_type": "accepted_risk",
            "reason": "The release has a compensating control",
            "comment": "Review in the next cycle",
        },
    )
    assert review_response.status_code == 302
    assert PolicyViolationReview.objects.filter(violation=violation).exists()


@pytest.mark.django_db
def test_policy_api_requires_administration_and_rechecks_project_operation_access() -> None:
    admin = get_user_model().objects.create_superuser(username="policy-api-admin")
    reader = get_user_model().objects.create_user(username="policy-api-reader")
    group = Group.objects.create(name="policy-api-readers")
    reader.groups.add(group)
    project, asset, scan = _scan(admin=admin, name="policy-api-project")
    _, hidden_asset, _ = _scan(admin=admin, name="policy-api-hidden")
    policy_client = APIClient()
    policy_client.force_authenticate(admin)
    created = policy_client.post(
        "/api/policies/",
        {
            "confirm": True,
            "name": "API policy",
            "scope": "global",
            "rules": _severity_rules(),
        },
        format="json",
    )
    assert created.status_code == 201
    policy_id = created.data["id"]
    next_version = policy_client.post(
        f"/api/policies/{policy_id}/versions/",
        {"confirm": True, "rules": _severity_rules("critical")},
        format="json",
    )
    assert next_version.status_code == 201
    assert next_version.data["version"] == 2
    assert policy_client.post(
        f"/api/policies/{policy_id}/enable/",
        {"confirm": True, "enabled": False},
        format="json",
    ).status_code == 200
    assert policy_client.post(
        f"/api/policies/{policy_id}/enable/",
        {"confirm": True, "enabled": True},
        format="json",
    ).status_code == 200
    first_batch = policy_client.post(
        f"/api/policies/{policy_id}/reevaluate/",
        {"confirm": True, "limit": 1},
        format="json",
    )
    assert first_batch.status_code == 200
    assert first_batch.data["processed"] == 1
    assert first_batch.data["has_more"] is True
    second_batch = policy_client.post(
        f"/api/policies/{policy_id}/reevaluate/",
        {
            "confirm": True,
            "after_scan_run_id": first_batch.data["after_scan_run_id"],
            "limit": 1,
        },
        format="json",
    )
    assert second_batch.status_code == 200
    assert second_batch.data["processed"] == 1
    assert second_batch.data["has_more"] is False

    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    ConfigurationState.objects.update_or_create(
        pk=1, defaults={"overrides": {"access.project_isolation_enabled": True}}
    )
    project_client = APIClient()
    project_client.force_authenticate(reader)
    body = {"asset_id": asset.pk, "scan_run_id": scan.pk}
    assert project_client.post(
        "/api/policy-evaluations/", body, format="json"
    ).status_code == 403
    assert project_client.get(
        "/api/policy-evaluations/results/", {"asset_id": asset.pk}
    ).status_code == 200
    assert project_client.get(
        "/api/policy-evaluations/results/", {"asset_id": hidden_asset.pk}
    ).status_code == 404

    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=True,
        can_export_sbom=False,
    )
    evaluated = project_client.post("/api/policy-evaluations/", body, format="json")
    assert evaluated.status_code == 200
    assert evaluated.data["outcome"] == "pass"

    project_client.force_authenticate(reader)
    assert project_client.post(
        "/api/policies/",
        {"confirm": True, "name": "Forbidden", "scope": "global", "rules": _severity_rules()},
        format="json",
    ).status_code == 403


@pytest.mark.django_db
def test_policy_violation_review_is_audited_expires_and_can_be_revoked() -> None:
    admin = get_user_model().objects.create_superuser(username="policy-review-admin")
    project, asset, scan = _scan(admin=admin, name="policy-review-project")
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="e" * 64,
        external_id="CVE-2026-9876",
        package_name="review-package",
        severity="critical",
    )
    policies.create_policy(
        actor_id=admin.pk,
        name="Reviewable severity policy",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )
    policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    violation = SecurityPolicyViolation.objects.get(
        evaluation__asset=asset, rule_id="severity-gate"
    )
    client = APIClient()
    client.force_authenticate(admin)
    listed = client.get(
        "/api/policy-violations/",
        {"asset_id": asset.pk, "outcome": "fail", "review_status": "unreviewed"},
    )
    assert listed.status_code == 200
    assert listed.data["total"] == 1
    assert listed.data["items"][0]["id"] == violation.pk

    url = f"/api/policy-violations/{violation.pk}/review/"
    body = {
        "confirm": True,
        "status": "accepted_risk",
        "justification_type": "accepted_risk",
        "reason": "Compensating control is active",
        "comment": "Review again next sprint",
        "expires_at": (timezone.now() + timedelta(days=2)).isoformat(),
    }
    accepted = client.post(url, body, format="json")
    assert accepted.status_code == 200
    assert accepted.data["review"]["effective_status"] == "accepted_risk"
    assert PolicyViolationReviewEvent.objects.filter(
        violation=violation, event_type="approval"
    ).count() == 1

    revoked = client.post(
        url,
        {
            "confirm": True,
            "status": "open",
            "reason": "Compensating control was removed",
        },
        format="json",
    )
    assert revoked.status_code == 200
    assert PolicyViolationReviewEvent.objects.filter(
        violation=violation, event_type="revocation"
    ).count() == 1

    expired = client.post(url, body, format="json")
    assert expired.status_code == 200
    PolicyViolationReview.objects.filter(violation=violation).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )
    expired_list = client.get(
        "/api/policy-violations/",
        {"asset_id": asset.pk, "review_status": "expired"},
    )
    assert expired_list.status_code == 200
    assert expired_list.data["items"][0]["review"]["is_expired"] is True
    assert expired_list.data["items"][0]["review"]["effective_status"] == "open"


@pytest.mark.django_db
def test_policy_violation_api_enforces_project_read_and_operate_permissions() -> None:
    admin = get_user_model().objects.create_superuser(username="policy-access-admin")
    reader = get_user_model().objects.create_user(username="policy-access-reader")
    group = Group.objects.create(name="policy-access-readers")
    reader.groups.add(group)
    project, asset, scan = _scan(admin=admin, name="policy-access-project")
    policies.create_policy(
        actor_id=admin.pk,
        name="Visible policy violation",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="f" * 64,
        external_id="CVE-2026-4567",
        package_name="access-package",
        severity="critical",
    )
    policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    violation = SecurityPolicyViolation.objects.get(evaluation__asset=asset)
    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    ConfigurationState.objects.update_or_create(
        pk=1, defaults={"overrides": {"access.project_isolation_enabled": True}}
    )

    client = APIClient()
    client.force_authenticate(reader)
    visible = client.get("/api/policy-violations/", {"asset_id": asset.pk})
    assert visible.status_code == 200
    assert visible.data["total"] == 1
    assert client.get(
        "/api/policy-violations/", {"asset_id": asset.pk + 10000}
    ).data["total"] == 0
    denied = client.post(
        f"/api/policy-violations/{violation.pk}/review/",
        {"confirm": True, "status": "closed", "reason": "Not authorized"},
        format="json",
    )
    assert denied.status_code == 403
    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=True,
        can_export_sbom=False,
    )
    web_client = Client()
    web_client.force_login(reader)
    page = web_client.get("/policies/")
    assert page.status_code == 200
    assert b"Guardar revisi" in page.content
    web_review = web_client.post(
        "/policies/",
        {
            "violation_id": violation.pk,
            "status": "closed",
            "reason": "Reviewed by the project operator",
        },
    )
    assert web_review.status_code == 302
    assert PolicyViolationReview.objects.filter(violation=violation).exists()


@pytest.mark.django_db
def test_mcp_lists_and_reviews_policy_violations_with_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from django.conf import settings

    from ciclosec.mcp import server as mcp_server

    admin = get_user_model().objects.create_superuser(username="policy-mcp-admin")
    project, asset, scan = _scan(admin=admin, name="policy-mcp-project")
    Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="1" * 64,
        external_id="CVE-2026-7654",
        package_name="mcp-package",
        severity="critical",
    )
    policies.create_policy(
        actor_id=admin.pk,
        name="MCP review policy",
        scope="project",
        project_id=project.pk,
        rules=_severity_rules(),
    )
    policies.evaluate_scan_policies(
        actor_id=admin.pk, asset_id=asset.pk, scan_run_id=scan.pk
    )
    violation = SecurityPolicyViolation.objects.get(evaluation__asset=asset)
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", True)
    monkeypatch.setattr(mcp_server, "_finding_decision_operator", lambda: admin)
    monkeypatch.setattr(mcp_server, "current_project_actor_id", lambda: admin.pk)
    monkeypatch.setattr(
        mcp_server,
        "_require_mcp_asset_access",
        lambda _asset_id, _permission: None,
    )

    listed = mcp_server.list_policy_violations(asset_id=asset.pk)
    assert listed.total == 1
    assert listed.items[0].id == violation.pk
    with pytest.raises(ValueError, match="confirmation"):
        mcp_server.review_policy_violation(
            violation_id=violation.pk,
            status="accepted_risk",
            reason="Reviewed via MCP",
            confirm=False,
        )
    result = mcp_server.review_policy_violation(
        violation_id=violation.pk,
        status="accepted_risk",
        reason="Reviewed via MCP",
        confirm=True,
        justification_type="accepted_risk",
        comment="Control verified",
    )
    assert result.status == "accepted_risk"
    assert result.comment == "Control verified"
