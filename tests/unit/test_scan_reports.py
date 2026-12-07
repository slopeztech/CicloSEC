"""Tests for report boundaries and offline renderers."""

import csv
import io
import json
import os
from datetime import timedelta
from pathlib import Path

import pytest
from django.utils import timezone
from openpyxl import load_workbook
from pypdf import PdfReader

from ciclosec.assets.models import Asset
from ciclosec.findings.models import Finding
from ciclosec.inventory.models import SBOMDocument
from ciclosec.inventory.sbom import ingest_sbom
from ciclosec.scans.models import PortObservation, ScanRun
from ciclosec.scans.report_presentation import advisory_url
from ciclosec.scans.report_renderers import MAX_REPORT_BYTES, _spreadsheet_safe, render_report
from ciclosec.scans.reports import MAX_FINDINGS, MAX_SCANS, ReportError, build_report


@pytest.mark.django_db
def test_report_redacts_untrusted_data_and_renders_all_formats() -> None:
    asset = Asset.objects.create(name="sensitive asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="private source",
        status=ScanRun.Status.PARTIAL,
        error_summary="secret error",
        warnings=["secret warning"],
    )
    finding = Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="f" * 64,
        kind=Finding.Kind.SECRET,
        source=Finding.Source.TRIVY,
        severity="high",
        title="secret title",
        source_path="private/source",
        evidence={"secret": "sensitive evidence"},
        external_id="CVE-2025-1234",
    )
    report = build_report(scan_id=scan.pk)
    assert report.scans[0].status == "partial"
    assert report.scans[0].warning_count == 1
    assert report.findings[0].id == finding.pk
    assert "secret" not in report.model_dump_json().replace('"kind":"secret"', "")
    assert "sensitive" not in report.model_dump_json()
    for format in ("html", "pdf", "json", "csv", "xlsx", "markdown", "sarif"):
        data = render_report(report, format)  # type: ignore[arg-type]
        assert data
        assert b"sensitive evidence" not in data
    assert json.loads(render_report(report, "json"))["schema_version"] == "1.5"
    sarif = json.loads(render_report(report, "sarif"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["properties"]["id"] == finding.pk
    csv_rows = list(csv.reader(io.StringIO(render_report(report, "csv").decode())))
    assert csv_rows[-1][1] == str(finding.pk)
    assert csv_rows[-1][9] == "CVE-2025-1234"
    workbook = load_workbook(io.BytesIO(render_report(report, "xlsx")), data_only=False)
    assert workbook.active.cell(4, 2).value == finding.pk
    pdf_text = "".join(
        page.extract_text() for page in PdfReader(io.BytesIO(render_report(report, "pdf"))).pages
    )
    assert "CVE-2025-1234" in pdf_text
    assert "partial" in pdf_text


@pytest.mark.django_db
def test_license_evidence_is_opt_in_and_rendered_without_legal_conclusions() -> None:
    fixture = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    payload["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
    asset = Asset.objects.create(name="licensed report", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="fixture-scanner", status=ScanRun.Status.SUCCEEDED
    )
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)

    default = build_report(scan_id=scan.pk)
    detailed = build_report(scan_id=scan.pk, include_licenses=True)
    assert default.license_declarations == []
    assert detailed.license_declarations[0].normalized_expression == "MIT"
    assert detailed.license_declarations[0].status == "valid"
    for format in ("html", "pdf", "json", "csv", "xlsx", "markdown", "sarif"):
        output = render_report(detailed, format)  # type: ignore[arg-type]
        if format == "pdf":
            content = "".join(page.extract_text() for page in PdfReader(io.BytesIO(output)).pages)
        elif format == "xlsx":
            workbook = load_workbook(io.BytesIO(output), data_only=True)
            content = " ".join(
                str(cell.value)
                for row in workbook.active.iter_rows()
                for cell in row
                if cell.value is not None
            )
        else:
            content = output.decode("utf-8")
        assert "MIT" in content
    assert detailed.license_assessment_notice is not None
    assert "no es una conclusión jurídica" in detailed.license_assessment_notice


@pytest.mark.django_db
def test_report_includes_safe_diagnostics_in_all_formats() -> None:
    asset = Asset.objects.create(name="web", kind=Asset.Kind.DOMAIN)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="web-posture",
        status=ScanRun.Status.PARTIAL,
        error_summary="raw private error",
        metadata={"diagnostic_codes": [ScanRun.Diagnostic.WEB_PROBE_UNAVAILABLE, "private-secret"]},
    )
    report = build_report(scan_id=scan.pk)
    message = report.scans[0].diagnostic_messages[0]
    assert "comprobaciones web" in message
    for format in ("html", "markdown", "json", "csv", "sarif"):
        data = render_report(report, format).decode()  # type: ignore[arg-type]
        assert message in data
        assert "raw private error" not in data
        assert "private-secret" not in data
    sheet = load_workbook(io.BytesIO(render_report(report, "xlsx")), data_only=True).active
    assert any(message in str(cell.value) for row in sheet for cell in row)
    assert all("private-secret" not in str(cell.value) for row in sheet for cell in row)
    text = "".join(
        page.extract_text() for page in PdfReader(io.BytesIO(render_report(report, "pdf"))).pages
    )
    assert "comprobaciones web" in text
    assert "raw private error" not in text
    assert "private-secret" not in text


@pytest.mark.django_db
def test_report_and_mcp_include_sanitized_scanner_coverage_in_every_format() -> None:
    from django.contrib.auth import get_user_model
    from django.test import Client

    from ciclosec.mcp.server import get_scan_coverage

    asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="repository-security",
        status="partial",
        metadata={
            "source_results": {
                "trivy": {"status": "available", "finding_count": 3},
                "sbom": {"status": "available"},
                "private-secret": {"status": "available"},
            },
            "scanner_executions": {
                "trivy": {
                    "status": "available",
                    "finding_count": 3,
                    "duration_ms": 123,
                    "version": "trivy 1.2.3",
                    "diagnostic": "private-secret",
                    "arbitrary": "private-secret",
                },
            },
        },
    )
    report = build_report(scan_id=scan.pk)
    source = next(item for item in report.scans[0].sources if item.source == "trivy")
    assert (source.status, source.finding_count, source.duration_ms, source.version) == (
        "available",
        3,
        123,
        "1.2.3",
    )
    assert source.diagnostic is None
    assert any(item.source == "unknown" for item in report.scans[0].sources)
    assert get_scan_coverage(scan.pk).sources == report.scans[0].sources
    client = Client()
    client.force_login(get_user_model().objects.create_user(username="coverage-reader"))
    response = client.get(f"/api/scans/{scan.pk}/coverage/")
    assert response.status_code == 200
    assert response.json() == get_scan_coverage(scan.pk).model_dump(mode="json")
    for format in ("html", "markdown", "json", "csv", "sarif"):
        data = render_report(report, format).decode()  # type: ignore[arg-type]
        assert "trivy" in data and "123" in data
        assert "private-secret" not in data
    rows = list(csv.DictReader(io.StringIO(render_report(report, "csv").decode())))
    trivy = next(row for row in rows if row["type"] == "source" and row["source"] == "trivy")
    assert trivy["source_finding_count"] == "3" and trivy["source_duration_ms"] == "123"
    sheet = load_workbook(io.BytesIO(render_report(report, "xlsx")), data_only=True).active
    cells = [str(cell.value) for row in sheet for cell in row]
    assert "trivy" in cells and "123" in cells and "private-secret" not in cells
    pdf = PdfReader(io.BytesIO(render_report(report, "pdf")))
    text = "".join(page.extract_text() for page in pdf.pages)
    assert "trivy" in text and "123" in text and "private-secret" not in text
    scan.metadata["source_results"]["trivy"] = "private-secret"
    scan.save(update_fields=["metadata"])
    with pytest.raises(ReportError, match="coverage metadata"):
        build_report(scan_id=scan.pk)
    assert client.get(f"/api/scans/{scan.pk}/coverage/").status_code == 500


@pytest.mark.django_db
def test_report_evidence_requires_opt_in_and_never_exports_raw_or_secret_evidence() -> None:
    asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="repository-security")
    evidence = {
        "correlation": {
            "evidence": [
                {
                    "provider": "osv",
                    "source_status": "current",
                    "package_matches": True,
                    "version_result": False,
                    "scope_incomplete": False,
                    "package": "private-package",
                    "advisory_id": "private-secret",
                    "raw": "private-secret",
                }
            ]
        }
    }
    vulnerability = Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="a" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.OSV_SCANNER,
        evidence=evidence,
    )
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="b" * 64,
        kind=Finding.Kind.SECRET,
        source=Finding.Source.GITLEAKS,
        evidence=evidence,
    )
    assert build_report(scan_id=scan.pk).findings[0].correlation_evidence == []
    report = build_report(scan_id=scan.pk, include_evidence=True)
    item = next(item for item in report.findings if item.id == vulnerability.pk)
    assert item.correlation_evidence[0].provider == "osv"
    assert item.correlation_evidence[0].package_matches is True
    assert all(not item.correlation_evidence for item in report.findings if item.kind == "secret")
    for format in ("html", "markdown", "json", "csv", "sarif"):
        data = render_report(report, format).decode()  # type: ignore[arg-type]
        key = r"package\_matches" if format == "markdown" else "package_matches"
        assert key in data and "osv" in data
        assert "private-secret" not in data and "private-package" not in data
    sheet = load_workbook(io.BytesIO(render_report(report, "xlsx")), data_only=True).active
    cells = " ".join(str(cell.value) for row in sheet for cell in row)
    assert "package_matches" in cells and "private-secret" not in cells
    pdf = PdfReader(io.BytesIO(render_report(report, "pdf")))
    text = "".join(page.extract_text() for page in pdf.pages)
    assert "package_matches" in text and "private-secret" not in text
    assert len(list(csv.reader(io.StringIO(render_report(report, "csv").decode())))[0]) == len(
        list(csv.reader(io.StringIO(render_report(report, "csv").decode())))[-1]
    )


@pytest.mark.django_db
@pytest.mark.parametrize("entries", [None, [{}] * 51, ["invalid"], [{"package_matches": 1}]])
def test_invalid_correlation_evidence_is_rejected_when_requested(entries: object) -> None:
    asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="repository-security")
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="a" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.OSV_SCANNER,
        evidence={"correlation": {"evidence": entries}},
    )
    assert build_report(scan_id=scan.pk).findings[0].correlation_evidence == []
    with pytest.raises(ReportError, match="Invalid correlation evidence"):
        build_report(scan_id=scan.pk, include_evidence=True)


@pytest.mark.django_db
def test_report_includes_tcp_observations_in_every_format() -> None:
    asset = Asset.objects.create(name="ip", kind=Asset.Kind.IP_ADDRESS)
    scan = ScanRun.objects.create(asset=asset, scanner_name="tcp-inventory", status="partial")
    PortObservation.objects.create(
        scan_run=scan,
        port=443,
        state="open",
        service="https",
        product="=unsafe<script>",
        version="1.2",
        detection="probed",
    )
    other = ScanRun.objects.create(asset=asset, scanner_name="tcp-inventory")
    PortObservation.objects.create(scan_run=other, port=22, state="closed")
    report = build_report(scan_id=scan.pk)
    assert len(report.ports) == 1
    assert not report.findings
    assert json.loads(render_report(report, "json"))["ports"][0]["product"] == "=unsafe<script>"
    sarif = json.loads(render_report(report, "sarif"))
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["properties"]["ports"][0]["port"] == 443
    rows = list(csv.DictReader(io.StringIO(render_report(report, "csv").decode())))
    port = next(row for row in rows if row["type"] == "port")
    assert port["port"] == "443" and port["product"] == "'=unsafe<script>"
    sheet = load_workbook(io.BytesIO(render_report(report, "xlsx")), data_only=False).active
    assert any(cell.value == "'=unsafe<script>" for row in sheet for cell in row)
    for format in ("html", "markdown"):
        text = render_report(report, format).decode()  # type: ignore[arg-type]
        assert "443" in text and "https" in text and "=unsafe" in text
        assert "<script>" not in text
    text = "".join(
        page.extract_text() for page in PdfReader(io.BytesIO(render_report(report, "pdf"))).pages
    )
    assert "443" in text and "https" in text and "=unsafe<script>" in text


@pytest.mark.django_db
def test_report_rejects_excess_port_observations(monkeypatch: pytest.MonkeyPatch) -> None:
    asset = Asset.objects.create(name="ip", kind=Asset.Kind.IP_ADDRESS)
    scan = ScanRun.objects.create(asset=asset, scanner_name="tcp-inventory")
    PortObservation.objects.create(scan_run=scan, port=1, state="closed")
    monkeypatch.setattr("ciclosec.scans.reports.MAX_PORTS", 1)
    assert len(build_report(scan_id=scan.pk).ports) == 1
    PortObservation.objects.create(scan_run=scan, port=2, state="closed")
    with pytest.raises(ReportError, match="Too many port observations"):
        build_report(scan_id=scan.pk)


@pytest.mark.django_db
def test_empty_tcp_report_does_not_imply_closed_ports() -> None:
    asset = Asset.objects.create(name="ip", kind=Asset.Kind.IP_ADDRESS)
    scan = ScanRun.objects.create(asset=asset, scanner_name="tcp-inventory", status="failed")
    report = build_report(scan_id=scan.pk)
    assert report.scans[0].analysis_type == "tcp"
    assert not report.ports
    html = render_report(report, "html").decode()
    assert "Observaciones TCP" in html
    assert "incompleto puede no cubrir todos los puertos" in html


@pytest.mark.django_db
def test_report_includes_safe_web_checks_and_rejects_unknown_content() -> None:
    asset = Asset.objects.create(name="web", kind=Asset.Kind.WEB_SERVICE)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="web-posture",
        status="partial",
        metadata={
            "web_checks": {
                "http": {"status": "available", "value": {"status": 200}},
                "dns_a": {"status": "unavailable", "value": None},
                "dns_spf": {"status": "available", "value": {"count": 1}},
                "dns_dmarc": {"status": "available", "value": {"count": 0}},
                "tls": {
                    "status": "available",
                    "value": {
                        "verified": True,
                        "expires_at": "2027-01-01T00:00:00+00:00",
                        "remaining_seconds": 200,
                        "negotiated_version": "TLSv1.3",
                    },
                },
            }
        },
    )
    report = build_report(scan_id=scan.pk)
    assert {check.name: check.status for check in report.web_checks} == {
        "http": "available",
        "dns_a": "unavailable",
        "tls": "available",
        "dns_spf": "available",
        "dns_dmarc": "available",
    }
    for format in ("json", "sarif", "csv", "xlsx", "html", "markdown", "pdf"):
        content = render_report(report, format)  # type: ignore[arg-type]
        if format == "xlsx":
            text = " ".join(
                str(cell.value)
                for row in load_workbook(io.BytesIO(content)).active
                for cell in row
                if cell.value is not None
            )
        elif format == "pdf":
            text = "".join(page.extract_text() for page in PdfReader(io.BytesIO(content)).pages)
        else:
            text = content.decode()
        assert ("dns\\_a" if format == "markdown" else "dns_a") in text
        assert "http" in text and "200" in text
    scan.metadata["web_checks"]["http"]["value"]["secret"] = "must-not-export"
    scan.save(update_fields=["metadata"])
    with pytest.raises(ReportError, match="web check"):
        build_report(scan_id=scan.pk)


@pytest.mark.django_db
def test_report_validates_scope_and_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    ScanRun.objects.create(asset=asset, scanner_name="fixture")
    ScanRun.objects.create(asset=asset, scanner_name="fixture")
    with pytest.raises(ReportError, match="exactly one"):
        build_report()
    with pytest.raises(ReportError, match="does not exist"):
        build_report(scan_id=999999)
    monkeypatch.setattr("ciclosec.scans.reports.MAX_SCANS", 1)
    with pytest.raises(ReportError, match="Too many scans"):
        build_report(asset_id=asset.pk)


@pytest.mark.django_db
def test_actual_record_limits_are_inclusive() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    ScanRun.objects.bulk_create(
        [ScanRun(asset=asset, scanner_name="fixture") for _ in range(MAX_SCANS)]
    )
    assert len(build_report(asset_id=asset.pk).scans) == MAX_SCANS
    extra_scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    with pytest.raises(ReportError, match="Too many scans"):
        build_report(asset_id=asset.pk)
    Finding.objects.bulk_create(
        [
            Finding(
                asset=asset,
                scan_run=extra_scan,
                fingerprint=f"{index:064x}",
                kind=Finding.Kind.VULNERABILITY,
                source=Finding.Source.TRIVY,
            )
            for index in range(MAX_FINDINGS)
        ],
        batch_size=500,
    )
    assert len(build_report(scan_id=extra_scan.pk).findings) == MAX_FINDINGS
    Finding.objects.create(
        asset=asset,
        scan_run=extra_scan,
        fingerprint=f"{MAX_FINDINGS:064x}",
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
    )
    with pytest.raises(ReportError, match="Too many findings"):
        build_report(scan_id=extra_scan.pk)


@pytest.mark.django_db
def test_asset_report_filters_period_and_affected_status() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    for index, status in enumerate(("confirmed", "potential")):
        Finding.objects.create(
            asset=asset,
            scan_run=scan,
            fingerprint=str(index) * 64,
            kind=Finding.Kind.VULNERABILITY,
            source=Finding.Source.TRIVY,
            affected_status=status,
            external_id="sensitive-untrusted-id",
        )
    report = build_report(
        asset_id=asset.pk,
        start=scan.created_at - timedelta(seconds=1),
        end=scan.created_at + timedelta(seconds=1),
        affected_status="confirmed",
    )
    assert len(report.scans) == len(report.findings) == 1
    assert report.findings[0].advisory_id is None
    assert build_report(asset_id=asset.pk, start=timezone.now() + timedelta(days=1)).scans == []
    with pytest.raises(ReportError, match="Start must precede end"):
        build_report(
            asset_id=asset.pk, start=timezone.now(), end=timezone.now() - timedelta(days=1)
        )


@pytest.mark.django_db
def test_report_rejects_invalid_warnings() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture", warnings={"invalid": True})
    with pytest.raises(ReportError, match="warnings are invalid"):
        build_report(scan_id=scan.pk)


@pytest.mark.django_db
def test_spreadsheet_and_html_renderers_escape_untrusted_strings() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="f" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
    )
    report = build_report(scan_id=scan.pk)
    report.findings[0].source = " =1+1"
    report.findings[0].advisory_id = "<script>alert(1)</script>"
    rows = list(csv.reader(io.StringIO(render_report(report, "csv").decode())))
    assert rows[-1][5] == "' =1+1"
    sheet = load_workbook(io.BytesIO(render_report(report, "xlsx")), data_only=False).active
    assert sheet.cell(4, 6).value == "' =1+1"
    assert sheet.cell(4, 6).data_type != "f"
    html = render_report(report, "html").decode()
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


@pytest.mark.django_db
def test_sarif_against_external_schema() -> None:
    schema_path = os.environ.get("CICLOSEC_TEST_SARIF_SCHEMA")
    if not schema_path:
        pytest.skip("Set CICLOSEC_TEST_SARIF_SCHEMA to the public SARIF 2.1.0 schema")
    from jsonschema.validators import validator_for

    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="fixture", status=ScanRun.Status.PARTIAL
    )
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="f" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
        severity="high",
        external_id="CVE-2025-1234",
    )
    PortObservation.objects.create(scan_run=scan, port=443, state="open", service="https")
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    validator = validator_for(schema)
    validator.check_schema(schema)
    validator(schema).validate(json.loads(render_report(build_report(scan_id=scan.pk), "sarif")))


@pytest.mark.django_db
def test_renderer_rejects_oversized_output(monkeypatch: pytest.MonkeyPatch) -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    report = build_report(asset_id=asset.pk)
    size = len(render_report(report, "json"))
    monkeypatch.setattr("ciclosec.scans.report_renderers.MAX_REPORT_BYTES", size)
    assert len(render_report(report, "json")) == size
    monkeypatch.setattr("ciclosec.scans.report_renderers.MAX_REPORT_BYTES", size - 1)
    with pytest.raises(ReportError, match="size limit"):
        render_report(report, "json")


@pytest.mark.django_db
def test_actual_output_byte_limit_is_inclusive() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="f" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
    )
    report = build_report(scan_id=scan.pk)
    report.findings[0].advisory_id = ""
    base_size = len(render_report(report, "json"))
    report.findings[0].advisory_id = "x" * (MAX_REPORT_BYTES - base_size)
    assert len(render_report(report, "json")) == MAX_REPORT_BYTES
    report.findings[0].advisory_id += "x"
    with pytest.raises(ReportError, match="size limit"):
        render_report(report, "json")


@pytest.mark.parametrize("value", ["=1+1", " +1", "-1", "@test", "\t=1"])
def test_spreadsheet_values_cannot_be_formulas(value: str) -> None:
    assert str(_spreadsheet_safe(value)).startswith("'")


@pytest.mark.django_db
def test_human_reports_show_safe_optional_package_details_and_guidance() -> None:
    asset = Asset.objects.create(name="private asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="fixture", status=ScanRun.Status.PARTIAL
    )
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="a" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
        severity="critical",
        affected_status="potential",
        external_id="CVE-2025-1234",
        package_name="=private|<pkg>",
        package_version="1.2",
    )
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="b" * 64,
        kind=Finding.Kind.SECRET,
        source=Finding.Source.TRIVY,
        package_name="SECRET-NEVER-EXPORTED",
    )
    default = build_report(scan_id=scan.pk)
    detailed = build_report(scan_id=scan.pk, include_packages=True)
    assert detailed.model_dump() == default.model_dump()
    for format in ("json", "csv", "sarif"):
        assert render_report(detailed, format) == render_report(default, format)  # type: ignore[arg-type]
    assert b"private" not in render_report(default, "html")
    html = render_report(detailed, "html").decode()
    assert "=private|&lt;pkg&gt;" in html
    assert "SECRET-NEVER-EXPORTED" not in html
    assert "https://nvd.nist.gov/vuln/detail/CVE-2025-1234" in html
    assert "escaneos incompletos" in html
    assert "pendientes" in html
    markdown = render_report(detailed, "markdown").decode()
    assert r"private\|" in markdown
    assert "https://nvd.nist.gov/vuln/detail/CVE-2025-1234" in markdown
    workbook = load_workbook(io.BytesIO(render_report(detailed, "xlsx")))
    assert workbook.active.cell(4, 20).value == "'=private|<pkg>"
    assert workbook.active.cell(4, 20).data_type != "f"
    assert workbook.active.cell(4, 10).hyperlink.target == (
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1234"
    )
    assert "Resumen" in workbook.sheetnames
    reader = PdfReader(io.BytesIO(render_report(detailed, "pdf")))
    text = "".join(page.extract_text() for page in reader.pages)
    assert "=private|<pkg>" in text
    assert "Recomendaciones" in text
    assert "SECRET-NEVER-EXPORTED" not in text
    links = [
        annotation.get_object().get("/A", {}).get("/URI")
        for page in reader.pages
        for annotation in page.get("/Annots", [])
    ]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2025-1234" in links


@pytest.mark.django_db
def test_optional_package_text_handles_controls_and_markup() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    Finding.objects.create(
        asset=asset,
        scan_run=scan,
        fingerprint="c" * 64,
        kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY,
        package_name="<script>|bad\x01text例",
        package_version="=1+1",
    )
    report = build_report(scan_id=scan.pk, include_packages=True)
    assert b"<script>" not in render_report(report, "html")
    assert b"&lt;script&gt;" in render_report(report, "html")
    assert b"\\|" in render_report(report, "markdown")
    pdf = PdfReader(io.BytesIO(render_report(report, "pdf")))
    assert r"\u4f8b" in "".join(page.extract_text() for page in pdf.pages)
    workbook = load_workbook(io.BytesIO(render_report(report, "xlsx")))
    assert workbook.active.cell(4, 20).value == "<script>|bad text例"
    assert workbook.active.cell(4, 21).value == "'=1+1"


@pytest.mark.django_db
def test_empty_and_multipage_reports_and_safe_advisory_urls() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    empty = build_report(asset_id=asset.pk)
    assert "No hay escaneos" in render_report(empty, "html").decode()
    assert "cero hallazgos" in render_report(empty, "markdown").decode()
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    findings = Finding.objects.bulk_create(
        [
            Finding(
                asset=asset,
                scan_run=scan,
                fingerprint=f"{index:064x}",
                kind=Finding.Kind.VULNERABILITY,
                source=Finding.Source.TRIVY,
                external_id="CVE-2025-1234",
            )
            for index in range(100)
        ]
    )
    reader = PdfReader(io.BytesIO(render_report(build_report(scan_id=scan.pk), "pdf")))
    assert len(reader.pages) > 1
    assert f"#{findings[-1].pk}" in "".join(page.extract_text() for page in reader.pages)
    assert advisory_url("CVE-2025-1234/evil") is None
    assert advisory_url("javascript:alert(1)") is None
    assert (
        advisory_url("GHSA-2345-6789-cfgh") == "https://github.com/advisories/GHSA-2345-6789-CFGH"
    )
