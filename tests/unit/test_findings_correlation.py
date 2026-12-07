"""Finding correlation and explainable risk-priority tests."""

import json
import pickle
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Event
from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import close_old_connections, connection, transaction
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, Project
from ciclosec.findings import tasks as finding_tasks
from ciclosec.findings.models import (
    Finding,
    FindingDecision,
    FindingDecisionEvent,
    RiskAssessment,
)
from ciclosec.findings.services import (
    FindingDecisionError,
    _evaluate_osv_affected,
    _package_identity_matches,
    effective_finding_decision,
    ensure_finding_identity,
    reevaluate_findings,
    review_finding,
    serialize_finding_decision,
)
from ciclosec.intelligence.models import (
    AdvisoryRecord,
    IntelligenceSource,
    Vulnerability,
    VulnerabilityAlias,
)
from ciclosec.inventory.models import ComponentOccurrence, SBOMDocument
from ciclosec.inventory.sbom import ingest_sbom
from ciclosec.scans.models import ScanRun

SBOM_FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"
pytestmark = pytest.mark.django_db


@pytest.fixture
def correlation_case() -> tuple[Finding, Vulnerability]:
    asset = Asset.objects.create(
        name="production-api",
        kind=Asset.Kind.REPOSITORY,
        environment=Asset.Environment.PRODUCTION,
        exposure=Asset.Exposure.INTERNET_FACING,
    )
    scan_run = ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    sbom = ingest_sbom(
        scan_run,
        SBOMDocument.Format.CYCLONEDX,
        json.loads(SBOM_FIXTURE.read_text(encoding="utf-8")),
    )
    occurrence = ComponentOccurrence.objects.get(
        sbom_document=sbom,
        component__name="Flask",
    )
    vulnerability = Vulnerability.objects.create(canonical_id="CVE-2026-0001")
    VulnerabilityAlias.objects.create(
        vulnerability=vulnerability,
        namespace=VulnerabilityAlias.Namespace.CVE,
        identifier="CVE-2026-0001",
    )
    finding = Finding.objects.create(
        scan_run=scan_run,
        asset=asset,
        component_occurrence=occurrence,
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="f" * 64,
        external_id="PYSEC-2026-1",
        package_name="Flask",
        package_version="2.2.0",
        evidence={"aliases": ["CVE-2026-0001"]},
    )
    return finding, vulnerability


def create_osv_record(
    vulnerability: Vulnerability,
    affected: list[dict[str, Any]],
) -> AdvisoryRecord:
    return AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.OSV,
        external_id="PYSEC-2026-1",
        raw_record={"affected": affected},
    )


def test_continuous_detection_creates_one_finding_per_sbom_occurrence_and_alias_group(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    occurrence = finding.component_occurrence
    assert occurrence is not None
    finding.delete()
    create_osv_record(
        vulnerability,
        [{"package": {"ecosystem": "PyPI", "name": "Flask"}, "versions": ["2.2.0"]}],
    )
    alias = Vulnerability.objects.create(
        canonical_id="OSV-2026-0001",
        merged_into=vulnerability,
    )
    AdvisoryRecord.objects.create(
        vulnerability=alias,
        provider=AdvisoryRecord.Provider.OSV,
        external_id="CVE-2026-0001",
        raw_record={
            "affected": [
                {"package": {"ecosystem": "PyPI", "name": "Flask"}, "versions": ["2.2.0"]}
            ]
        },
    )

    assert finding_tasks.reevaluate_findings_task.run() == 1
    detected = Finding.objects.get(component_occurrence=occurrence)
    assert detected.source == Finding.Source.CONTINUOUS_INTELLIGENCE
    assert detected.vulnerability_id == vulnerability.pk
    assert detected.affected_status == Finding.AffectedStatus.CONFIRMED
    assert detected.evidence["detection"]["advisory_ids"] == ["CVE-2026-0001", "PYSEC-2026-1"]

    assert finding_tasks.reevaluate_findings_task.run() == 1
    assert Finding.objects.filter(component_occurrence=occurrence).count() == 1


def test_continuous_detection_reuses_existing_scanner_finding_after_alias_resolution(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    occurrence = finding.component_occurrence
    assert occurrence is not None
    create_osv_record(
        vulnerability,
        [{"package": {"ecosystem": "PyPI", "name": "Flask"}, "versions": ["2.2.0"]}],
    )

    finding_tasks.reevaluate_findings_task.run()

    finding.refresh_from_db()
    assert finding.vulnerability_id == vulnerability.pk
    assert Finding.objects.filter(component_occurrence=occurrence).count() == 1


def test_continuous_detection_keeps_unknown_scope_potential_and_skips_known_unaffected_version(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    occurrence = finding.component_occurrence
    assert occurrence is not None
    scan_id = finding.scan_run_id
    finding.delete()
    create_osv_record(
        vulnerability,
        [
            {
                "package": {"ecosystem": "PyPI", "name": "Flask"},
                "ranges": [
                    {"type": "GIT", "events": [{"introduced": "abc123"}, {"fixed": "def456"}]}
                ],
            }
        ],
    )
    IntelligenceSource.objects.create(
        provider=AdvisoryRecord.Provider.OSV,
        status=IntelligenceSource.Status.UNAVAILABLE,
    )

    assert finding_tasks.reevaluate_findings_task.run() == 1
    detected = Finding.objects.get(component_occurrence=occurrence)
    assert detected.affected_status == Finding.AffectedStatus.POTENTIAL
    assert detected.confidence == Finding.Confidence.LOW
    assert detected.evidence["correlation"]["evidence"][0]["source_status"] == (
        IntelligenceSource.Status.UNAVAILABLE
    )

    detected.delete()
    AdvisoryRecord.objects.update(
        raw_record={
            "affected": [
                {"package": {"ecosystem": "PyPI", "name": "Flask"}, "versions": ["9.9.9"]}
            ]
        }
    )
    assert finding_tasks.reevaluate_findings_task.run() == 0
    assert not Finding.objects.filter(scan_run_id=scan_id).exists()


@pytest.mark.parametrize("advisory_version", ["2.2.0", "9.0.0"])
def test_scanner_version_without_sbom_occurrence_is_not_confirmed(
    correlation_case: tuple[Finding, Vulnerability], advisory_version: str
) -> None:
    finding, vulnerability = correlation_case
    finding.component_occurrence = None
    finding.evidence = {"aliases": ["CVE-2026-0001"], "ecosystem": "PyPI"}
    finding.save(update_fields=["component_occurrence", "evidence"])
    create_osv_record(
        vulnerability,
        [{"package": {"ecosystem": "PyPI", "name": "Flask"}, "versions": [advisory_version]}],
    )

    reevaluate_findings(scan_run_id=finding.scan_run_id)

    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.POTENTIAL
    assert finding.confidence == Finding.Confidence.LOW


@pytest.mark.parametrize(
    "provider", ["osv", "debian_osv", "ubuntu_osv", "redhat_osv", "alpine_osv"]
)
def test_distribution_advisories_do_not_confirm_without_release_matching(
    correlation_case: tuple[Finding, Vulnerability], provider: str
) -> None:
    finding, vulnerability = correlation_case
    occurrence = finding.component_occurrence
    assert occurrence is not None
    occurrence.component.ecosystem = "deb"
    occurrence.component.save(update_fields=["ecosystem"])
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=provider,
        external_id="distribution-example",
        raw_record={
            "affected": [
                {"package": {"ecosystem": "Ubuntu", "name": "Flask"}, "versions": ["2.2.0"]}
            ]
        },
    )
    reevaluate_findings(scan_run_id=finding.scan_run_id)
    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.POTENTIAL


@pytest.mark.parametrize(
    ("provider", "ecosystem", "local_ecosystem", "purl", "package_name", "affected", "fixed"),
    [
        (
            AdvisoryRecord.Provider.DEBIAN_OSV,
            "Debian:12",
            "deb",
            "pkg:deb/debian/flask@1.0-1+deb12u1?distro=debian-12",
            "Flask",
            "1.0-1+deb12u1",
            "1.0-1+deb12u2",
        ),
        (
            AdvisoryRecord.Provider.REDHAT_OSV,
            "Red Hat:9",
            "rpm",
            "pkg:rpm/curl@1.0-1.el9_1?distro=redhat-9",
            "curl",
            "1.0-1.el9_1",
            "1.0-1.el9_2",
        ),
    ],
)
def test_distribution_backport_ranges_use_release_context_and_native_version_order(
    correlation_case: tuple[Finding, Vulnerability],
    provider: str,
    ecosystem: str,
    local_ecosystem: str,
    purl: str,
    package_name: str,
    affected: str,
    fixed: str,
) -> None:
    finding, vulnerability = correlation_case
    occurrence = finding.component_occurrence
    assert occurrence is not None
    component = occurrence.component
    component.ecosystem = local_ecosystem
    component.name = package_name
    component.purl = purl
    component.save(update_fields=["ecosystem", "name", "purl"])
    occurrence.version = affected
    occurrence.save(update_fields=["version"])
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=provider,
        external_id="distribution-backport-example",
        raw_record={
            "affected": [
                {
                    "package": {"ecosystem": ecosystem, "name": package_name},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": fixed}],
                        }
                    ],
                }
            ]
        },
    )

    reevaluate_findings(scan_run_id=finding.scan_run_id)

    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.CONFIRMED
    occurrence.version = fixed
    occurrence.save(update_fields=["version"])
    reevaluate_findings(scan_run_id=finding.scan_run_id)
    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.NOT_AFFECTED


@pytest.mark.parametrize(
    ("purl", "advisory_ecosystem", "package_name"),
    [
        ("pkg:npm/example@1.2.3", "npm", "example"),
        ("pkg:pypi/Example_Pkg@1.2.3", "PyPI", "example-pkg"),
        ("pkg:maven/org.example/example@1.2.3", "Maven", "org.example:example"),
        ("pkg:nuget/Example@1.2.3", "NuGet", "example"),
        ("pkg:golang/github.com/example/example@1.2.3", "Go", "github.com/example/example"),
        ("pkg:composer/example/example@1.2.3", "Packagist", "example/example"),
        ("pkg:gem/example@1.2.3", "RubyGems", "example"),
        ("pkg:cargo/example@1.2.3", "crates.io", "example"),
        (
            "pkg:deb/debian/example@1.2.3?arch=amd64&distro=debian-12",
            "Debian",
            "example",
        ),
    ],
)
def test_sbom_ecosystem_identities_and_advisory_version_scopes(
    purl: str,
    advisory_ecosystem: str,
    package_name: str,
) -> None:
    from packageurl import PackageURL

    ecosystem = PackageURL.from_string(purl).type
    assert _package_identity_matches(ecosystem, package_name, advisory_ecosystem, package_name)
    assert _evaluate_osv_affected("1.2.3", {"versions": ["1.2.3"]}) == (
        True,
        Finding.Confidence.HIGH,
    )
    assert _evaluate_osv_affected("2.0.0", {"versions": ["1.2.3"]}) == (
        False,
        Finding.Confidence.HIGH,
    )


def test_reevaluation_task_sanitizes_correlation_failure_and_rolls_back(
    correlation_case: tuple[Finding, Vulnerability], monkeypatch: pytest.MonkeyPatch
) -> None:
    from ciclosec.findings import services

    finding, _vulnerability = correlation_case
    original_evidence = finding.evidence
    original_status = finding.affected_status

    def fail(*_args: object, **_kwargs: object) -> None:
        raise services.CorrelationError("private-correlation-sentinel")

    monkeypatch.setattr(services, "_risk_assessment", fail)
    with pytest.raises(services.CorrelationError) as caught:
        finding_tasks.reevaluate_findings_task.run()

    assert str(caught.value) == "Finding correlation failed."
    assert "private-correlation-sentinel" not in "".join(traceback.format_exception(caught.value))
    assert b"private-correlation-sentinel" not in pickle.dumps(caught.value)
    finding.refresh_from_db()
    assert finding.evidence == original_evidence
    assert finding.affected_status == original_status
    assert finding.evaluated_at is None
    assert not RiskAssessment.objects.filter(finding=finding).exists()


def test_reevaluation_task_does_not_hide_unexpected_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> int:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(finding_tasks, "reevaluate_findings", fail)
    with pytest.raises(RuntimeError, match="unexpected failure"):
        finding_tasks.reevaluate_findings_task.run()


def test_reevaluation_task_eager_failure_excludes_internal_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ciclosec.findings.services import CorrelationError

    def fail() -> int:
        raise CorrelationError("private-correlation-sentinel")

    monkeypatch.setattr(finding_tasks, "reevaluate_findings", fail)
    monkeypatch.setitem(
        finding_tasks.reevaluate_findings_task.app.conf, "task_store_eager_result", False
    )
    result = finding_tasks.reevaluate_findings_task.apply(throw=False)

    assert result.failed()
    assert isinstance(result.result, CorrelationError)
    assert str(result.result) == "Finding correlation failed."
    assert "private-correlation-sentinel" not in result.traceback


def test_reevaluation_task_returns_completed_count(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, _vulnerability = correlation_case

    assert finding_tasks.reevaluate_findings_task.run() == 1
    finding.refresh_from_db()
    assert finding.evaluated_at is not None
    assert RiskAssessment.objects.filter(finding=finding).exists()


def test_alias_relinking_and_risk_assessment_do_not_rerun_scanners(
    correlation_case: tuple[Finding, Vulnerability],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finding, vulnerability = correlation_case
    create_osv_record(
        vulnerability,
        [
            {
                "package": {"ecosystem": "PyPI", "name": "Flask"},
                "versions": ["2.2.0"],
            }
        ],
    )
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.NVD,
        external_id="CVE-2026-0001",
        raw_record={
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 9.8}},
                ]
            }
        },
    )
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.EPSS,
        external_id="CVE-2026-0001",
        raw_record={"epss": 0.125, "percentile": 0.75},
    )
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.CISA_KEV,
        external_id="CVE-2026-0001",
        raw_record={},
    )
    for provider in AdvisoryRecord.Provider.values:
        IntelligenceSource.objects.update_or_create(
            provider=provider,
            defaults={"status": IntelligenceSource.Status.CURRENT},
        )
    monkeypatch.setattr(
        "ciclosec.scanners.services.run_osv_scanner",
        lambda *_args, **_kwargs: pytest.fail("correlation must not invoke scanners"),
    )
    monkeypatch.setattr(
        "ciclosec.scanners.services.run_trivy_findings",
        lambda *_args, **_kwargs: pytest.fail("correlation must not invoke scanners"),
    )

    assert reevaluate_findings() == 1

    finding.refresh_from_db()
    assessment = RiskAssessment.objects.get(finding=finding)
    assert finding.vulnerability_id == vulnerability.pk
    assert finding.affected_status == Finding.AffectedStatus.CONFIRMED
    assert finding.confidence == Finding.Confidence.HIGH
    assert assessment.score == 82
    assert assessment.level == RiskAssessment.Level.CRITICAL
    assert assessment.policy_version == "risk-v1"
    assert "CVSS" in assessment.explanation
    assert "Source freshness" in assessment.explanation
    assert assessment.factors["source_freshness"][AdvisoryRecord.Provider.EPSS] == "current"
    assert ScanRun.objects.count() == 1
    assert SBOMDocument.objects.count() == 1


def test_unsupported_version_syntax_remains_potential(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    create_osv_record(
        vulnerability,
        [
            {
                "package": {"ecosystem": "PyPI", "name": "flask"},
                "ranges": [
                    {
                        "type": "GIT",
                        "events": [{"introduced": "abc123"}, {"fixed": "def456"}],
                    }
                ],
            }
        ],
    )

    reevaluate_findings()

    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.POTENTIAL
    assert finding.confidence == Finding.Confidence.LOW
    assert finding.risk_assessment.score is None
    assert finding.risk_assessment.level == RiskAssessment.Level.UNKNOWN


def test_exact_version_outside_advisory_scope_is_not_affected(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    create_osv_record(
        vulnerability,
        [
            {
                "package": {"ecosystem": "PyPI", "name": "Flask"},
                "versions": ["2.2.5"],
            }
        ],
    )

    reevaluate_findings()

    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.NOT_AFFECTED
    assert finding.confidence == Finding.Confidence.HIGH
    assert finding.risk_assessment.score is None


def test_unknown_advisory_scope_prevents_a_false_not_affected_result(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    create_osv_record(
        vulnerability,
        [
            {
                "package": {"ecosystem": "PyPI", "name": "Flask"},
                "versions": ["2.2.5"],
            },
            {
                "package": {"ecosystem": "PyPI"},
                "versions": ["2.2.0"],
            },
        ],
    )

    reevaluate_findings()

    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.POTENTIAL
    assert finding.confidence == Finding.Confidence.LOW
    assert finding.risk_assessment.score is None
    assert finding.evidence["correlation"]["evidence"][0]["scope_incomplete"] is True


def test_nvd_cpe_evidence_does_not_confirm_package_applicability(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    AdvisoryRecord.objects.create(
        vulnerability=vulnerability,
        provider=AdvisoryRecord.Provider.NVD,
        external_id="CVE-2026-0001",
        raw_record={
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 7.5}},
                ]
            },
            "configurations": [{"nodes": []}],
        },
    )

    reevaluate_findings()

    finding.refresh_from_db()
    assert finding.affected_status == Finding.AffectedStatus.PENDING_VERIFICATION
    assert finding.confidence == Finding.Confidence.UNKNOWN
    assert finding.risk_assessment.score == 45
    assert "provisional" in finding.risk_assessment.explanation


def test_human_review_is_audited_and_does_not_change_technical_result(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, _vulnerability = correlation_case
    reevaluate_findings()
    finding.refresh_from_db()
    technical_status = finding.affected_status
    technical_confidence = finding.confidence
    actor = get_user_model().objects.create_user(username="reviewer", is_staff=True)
    assignee = get_user_model().objects.create_user(username="assignee")

    decision = review_finding(
        finding_id=finding.pk,
        status=FindingDecision.Status.ACCEPTED_RISK,
        reason="Reviewed with compensating controls",
        actor=actor,
        assignee=assignee,
    )

    finding.refresh_from_db()
    assert decision.status == FindingDecision.Status.ACCEPTED_RISK
    assert decision.assignee == assignee
    assert FindingDecisionEvent.objects.filter(finding=finding).count() == 1
    assert finding.affected_status == technical_status
    assert finding.confidence == technical_confidence
    reevaluate_findings(scan_run_id=finding.scan_run_id)
    finding.refresh_from_db()
    assert finding.decision.status == FindingDecision.Status.ACCEPTED_RISK


def test_human_review_requires_reason_and_assignee(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, _vulnerability = correlation_case
    actor = get_user_model().objects.create_user(username="reviewer-two", is_staff=True)

    with pytest.raises(FindingDecisionError, match="reason"):
        review_finding(
            finding_id=finding.pk,
            status=FindingDecision.Status.CLOSED,
            reason=" ",
            actor=actor,
        )
    with pytest.raises(FindingDecisionError, match="assignee"):
        review_finding(
            finding_id=finding.pk,
            status=FindingDecision.Status.ASSIGNED,
            reason="Needs investigation",
            actor=actor,
        )


def test_finding_review_inherits_only_exact_project_scoped_identity_and_audits_expiry(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, vulnerability = correlation_case
    reviewer = get_user_model().objects.create_superuser(username="identity-reviewer")
    project = Project.objects.create(name="review-project")
    finding.asset.project = project
    finding.asset.save(update_fields=["project"])
    finding.vulnerability = vulnerability
    finding.save(update_fields=["vulnerability"])
    finding.refresh_from_db()

    same_identity = Finding.objects.create(
        scan_run=finding.scan_run,
        asset=finding.asset,
        component_occurrence=finding.component_occurrence,
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="a" * 64,
        external_id=finding.external_id,
        package_name=finding.package_name,
        package_version=finding.package_version,
        vulnerability=vulnerability,
    )
    different_version = Finding.objects.create(
        scan_run=finding.scan_run,
        asset=finding.asset,
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="b" * 64,
        external_id=finding.external_id,
        package_name=finding.package_name,
        package_version="2.2.1",
        vulnerability=vulnerability,
        evidence={"package_url": "pkg:pypi/flask@2.2.1"},
    )
    other_project = Project.objects.create(name="other-review-project")
    other_asset = Asset.objects.create(
        name="other-review-asset",
        kind=Asset.Kind.REPOSITORY,
        project=other_project,
    )
    other_scan = ScanRun.objects.create(
        asset=other_asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    other_project_finding = Finding.objects.create(
        scan_run=other_scan,
        asset=other_asset,
        source=Finding.Source.OSV_SCANNER,
        kind=Finding.Kind.VULNERABILITY,
        fingerprint="c" * 64,
        external_id=finding.external_id,
        package_name=finding.package_name,
        package_version=finding.package_version,
        vulnerability=vulnerability,
        evidence={"package_url": finding.component_occurrence.component.purl},
    )
    identity = ensure_finding_identity(finding)
    same_identity_identity = ensure_finding_identity(same_identity)
    version_identity = ensure_finding_identity(different_version)
    other_project_identity = ensure_finding_identity(other_project_finding)
    assert identity is not None
    assert same_identity_identity == identity
    assert version_identity is not None and version_identity != identity
    assert other_project_identity is not None and other_project_identity != identity

    decision = review_finding(
        finding_id=finding.pk,
        status=FindingDecision.Status.ACCEPTED_RISK,
        reason="A compensating control was verified",
        actor=reviewer,
        justification_type=FindingDecision.JustificationType.ACCEPTED_RISK,
        comment="Recheck during the next release",
    )
    inherited = effective_finding_decision(same_identity)
    assert inherited == decision
    assert serialize_finding_decision(
        inherited, finding_id=same_identity.pk
    )["is_inherited"] is True
    api_client = APIClient()
    api_client.force_authenticate(user=reviewer)
    inherited_api = api_client.get(f"/api/findings/{same_identity.pk}/")
    assert inherited_api.status_code == 200
    assert inherited_api.data["decision"]["is_inherited"] is True
    assert inherited_api.data["decision"]["comment"] == "Recheck during the next release"
    assert inherited_api.data["decision_events"][0]["justification_type"] == "accepted_risk"
    assert effective_finding_decision(different_version) is None
    assert effective_finding_decision(other_project_finding) is None

    revoked = review_finding(
        finding_id=same_identity.pk,
        status=FindingDecision.Status.OPEN,
        reason="Compensating control was removed",
        actor=reviewer,
    )
    assert revoked.status == FindingDecision.Status.OPEN
    assert FindingDecisionEvent.objects.filter(
        identity=identity, event_type=FindingDecisionEvent.EventType.REVOCATION
    ).count() == 1
    assert effective_finding_decision(finding).status == FindingDecision.Status.OPEN

    expiry = timezone.now() + timedelta(days=1)
    expiring_decision = review_finding(
        finding_id=different_version.pk,
        status=FindingDecision.Status.ACCEPTED_RISK,
        reason="Temporary mitigation",
        actor=reviewer,
        expires_at=expiry,
    )
    FindingDecision.objects.filter(pk=expiring_decision.pk).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )
    expired = effective_finding_decision(different_version)
    assert expired is not None
    serialized = serialize_finding_decision(expired, finding_id=different_version.pk)
    assert serialized["status"] == FindingDecision.Status.ACCEPTED_RISK
    assert serialized["effective_status"] == FindingDecision.Status.OPEN
    assert serialized["is_expired"] is True


def test_finding_api_exposes_read_only_correlation_and_risk(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, _vulnerability = correlation_case
    reevaluate_findings()
    user = get_user_model().objects.create_user(username="findings-api-test")
    client = APIClient()
    client.force_authenticate(user=user)

    response = client.get(f"/api/findings/{finding.pk}/")

    assert response.status_code == 200
    assert response.data["affected_status"] == Finding.AffectedStatus.PENDING_VERIFICATION
    assert response.data["confidence"] == Finding.Confidence.UNKNOWN
    assert response.data["risk_assessment"]["score"] is None
    assert response.data["risk_assessment"]["level"] == RiskAssessment.Level.UNKNOWN


def test_finding_api_accepts_staff_decision_and_rejects_regular_user(
    correlation_case: tuple[Finding, Vulnerability],
) -> None:
    finding, _vulnerability = correlation_case
    staff = get_user_model().objects.create_user(username="staff-reviewer", is_staff=True)
    regular = get_user_model().objects.create_user(username="regular-reviewer")

    regular_client = APIClient()
    regular_client.force_authenticate(user=regular)
    denied = regular_client.post(
        f"/api/findings/{finding.pk}/decision/",
        {"status": FindingDecision.Status.CLOSED, "reason": "No longer applicable"},
        format="json",
    )
    assert denied.status_code == 403

    staff_client = APIClient()
    staff_client.force_authenticate(user=staff)
    response = staff_client.post(
        f"/api/findings/{finding.pk}/decision/",
        {"status": FindingDecision.Status.FALSE_POSITIVE, "reason": "Confirmed test fixture"},
        format="json",
    )
    assert response.status_code == 200
    assert response.data["decision"]["status"] == FindingDecision.Status.FALSE_POSITIVE


@pytest.mark.parametrize(
    ("role", "allowed"),
    [("reader", False), ("operator", True), ("superuser", True), ("inactive", False)],
)
@pytest.mark.parametrize("channel", ["web", "api"])
def test_finding_review_role_matrix(
    correlation_case: tuple[Finding, Vulnerability], role: str, allowed: bool, channel: str
) -> None:
    finding, _ = correlation_case
    user = get_user_model().objects.create_user(
        username=role,
        is_staff=role in {"operator", "inactive"},
        is_superuser=role == "superuser",
        is_active=role != "inactive",
    )
    client = Client()
    client.force_login(user)
    if channel == "web":
        detail = client.get(f"/findings/{finding.pk}/")
        if role != "inactive":
            assert (b"Registrar decisi" in detail.content) is allowed
        path = f"/findings/{finding.pk}/review/"
    else:
        path = f"/api/findings/{finding.pk}/decision/"
    response = client.post(path, {"status": "closed", "reason": "Synthetic review"})
    expected = (
        (302 if channel == "web" else 200)
        if allowed
        else (302 if channel == "web" and role == "inactive" else 403)
    )
    assert response.status_code == expected
    assert FindingDecisionEvent.objects.filter(finding=finding).count() == int(allowed)


@pytest.mark.parametrize("channel", ["web", "api"])
def test_finding_review_rejects_anonymous_and_requires_csrf(
    correlation_case: tuple[Finding, Vulnerability], channel: str
) -> None:
    finding, _ = correlation_case
    path = (
        f"/findings/{finding.pk}/review/"
        if channel == "web"
        else f"/api/findings/{finding.pk}/decision/"
    )
    client = Client(enforce_csrf_checks=True)
    data = {"status": "closed", "reason": "Synthetic review"}
    assert client.post(path, data).status_code in {302, 403}
    actor = get_user_model().objects.create_user(username="csrf-reviewer", is_staff=True)
    client.force_login(actor)
    assert client.post(path, data).status_code == 403
    assert not FindingDecisionEvent.objects.filter(finding=finding).exists()


def test_review_rechecks_stale_actor_and_rolls_back_on_audit_failure(
    correlation_case: tuple[Finding, Vulnerability], monkeypatch: pytest.MonkeyPatch
) -> None:
    finding, _ = correlation_case
    actor = get_user_model().objects.create_user(username="stale-reviewer", is_staff=True)
    get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)
    with pytest.raises(PermissionDenied):
        review_finding(finding_id=finding.pk, status="closed", reason="Review", actor=actor)
    assert not FindingDecision.objects.filter(finding=finding).exists()

    get_user_model().objects.filter(pk=actor.pk).update(is_staff=True)

    def fail_event(**kwargs: object) -> None:
        raise RuntimeError("Synthetic audit failure")

    monkeypatch.setattr(FindingDecisionEvent.objects, "create", fail_event)
    with pytest.raises(RuntimeError, match="Synthetic audit failure"):
        review_finding(finding_id=finding.pk, status="closed", reason="Review", actor=actor)
    assert not FindingDecision.objects.filter(finding=finding).exists()
    assert not FindingDecisionEvent.objects.filter(finding=finding).exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
@pytest.mark.parametrize("channel", ["web", "mcp"])
def test_concurrent_revocation_prevents_finding_review(
    correlation_case: tuple[Finding, Vulnerability],
    monkeypatch: pytest.MonkeyPatch,
    channel: str,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Finding review concurrency requires PostgreSQL row locking")
    finding, _ = correlation_case
    actor = get_user_model().objects.create_user(
        username="concurrent-reviewer", is_staff=True, is_superuser=channel == "mcp"
    )
    if channel == "mcp":
        from django.conf import settings

        from ciclosec.mcp import server

        monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", True)
        monkeypatch.setattr(server, "_finding_decision_operator", lambda: actor)
    locked, attempted, release = Event(), Event(), Event()

    def revoke() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                user = get_user_model().objects.select_for_update().get(pk=actor.pk)
                user.is_staff = False
                user.save(update_fields=["is_staff"])
                locked.set()
                assert release.wait(15)
        finally:
            connection.close()

    def review() -> None:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and "auth_user" in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            error = PermissionError if channel == "mcp" else PermissionDenied
            with connection.execute_wrapper(observe), pytest.raises(error):
                if channel == "mcp":
                    server.review_finding(
                        finding_id=finding.pk, status="closed", reason="Review", confirm=True
                    )
                else:
                    review_finding(
                        finding_id=finding.pk, status="closed", reason="Review", actor=actor
                    )
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        revocation = executor.submit(revoke)
        try:
            assert locked.wait(15)
            decision = executor.submit(review)
            assert attempted.wait(15)
            assert not decision.done()
        finally:
            release.set()
        revocation.result(timeout=15)
        decision.result(timeout=15)
    assert not FindingDecision.objects.filter(finding=finding).exists()
    assert not FindingDecisionEvent.objects.filter(finding=finding).exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_mcp_review_finishes_before_later_staff_revocation(
    correlation_case: tuple[Finding, Vulnerability], monkeypatch: pytest.MonkeyPatch
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Finding review concurrency requires PostgreSQL row locking")
    from django.conf import settings

    from ciclosec.mcp import server

    finding, _ = correlation_case
    actor = get_user_model().objects.create_user(
        username="review-before-revocation", is_staff=True, is_superuser=True
    )
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.mcp, "allow_finding_decisions", True)
    monkeypatch.setattr(server, "_finding_decision_operator", lambda: actor)
    locked, attempted, release = Event(), Event(), Event()
    create_event = FindingDecisionEvent.objects.create

    def wait_after_event(**kwargs: Any) -> FindingDecisionEvent:
        event = create_event(**kwargs)
        locked.set()
        assert release.wait(15)
        return event

    monkeypatch.setattr(FindingDecisionEvent.objects, "create", wait_after_event)

    def review() -> None:
        close_old_connections()
        try:
            server.review_finding(
                finding_id=finding.pk, status="closed", reason="Review", confirm=True
            )
        finally:
            connection.close()

    def revoke() -> None:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if 'UPDATE "auth_user"' in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        decision = executor.submit(review)
        try:
            assert locked.wait(15)
            revocation = executor.submit(revoke)
            assert attempted.wait(15)
            assert not revocation.done()
        finally:
            release.set()
        decision.result(timeout=15)
        revocation.result(timeout=15)
    actor.refresh_from_db()
    assert actor.is_superuser and not actor.is_staff
    assert FindingDecision.objects.get(finding=finding).status == "closed"
    assert FindingDecisionEvent.objects.filter(finding=finding).count() == 1
