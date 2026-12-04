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
from ciclosec.scans.models import ScanRun
from ciclosec.scans.report_renderers import MAX_REPORT_BYTES, _spreadsheet_safe, render_report
from ciclosec.scans.reports import MAX_FINDINGS, MAX_SCANS, ReportError, build_report


@pytest.mark.django_db
def test_report_redacts_untrusted_data_and_renders_all_formats() -> None:
    asset = Asset.objects.create(name="sensitive asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="private source", status=ScanRun.Status.PARTIAL,
        error_summary="secret error", warnings=["secret warning"],
    )
    finding = Finding.objects.create(
        asset=asset, scan_run=scan, fingerprint="f" * 64, kind=Finding.Kind.SECRET,
        source=Finding.Source.TRIVY, severity="high", title="secret title",
        source_path="private/source", evidence={"secret": "sensitive evidence"},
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
    assert json.loads(render_report(report, "json"))["schema_version"] == "1.0"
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
    Finding.objects.bulk_create([
        Finding(
            asset=asset, scan_run=extra_scan, fingerprint=f"{index:064x}",
            kind=Finding.Kind.VULNERABILITY, source=Finding.Source.TRIVY,
        )
        for index in range(MAX_FINDINGS)
    ], batch_size=500)
    assert len(build_report(scan_id=extra_scan.pk).findings) == MAX_FINDINGS
    Finding.objects.create(
        asset=asset, scan_run=extra_scan, fingerprint=f"{MAX_FINDINGS:064x}",
        kind=Finding.Kind.VULNERABILITY, source=Finding.Source.TRIVY,
    )
    with pytest.raises(ReportError, match="Too many findings"):
        build_report(scan_id=extra_scan.pk)


@pytest.mark.django_db
def test_asset_report_filters_period_and_affected_status() -> None:
    asset = Asset.objects.create(name="fixture", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="fixture")
    for index, status in enumerate(("confirmed", "potential")):
        Finding.objects.create(
            asset=asset, scan_run=scan, fingerprint=str(index) * 64,
            kind=Finding.Kind.VULNERABILITY, source=Finding.Source.TRIVY,
            affected_status=status, external_id="sensitive-untrusted-id",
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
        asset=asset, scan_run=scan, fingerprint="f" * 64, kind=Finding.Kind.VULNERABILITY,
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
        asset=asset, scan_run=scan, fingerprint="f" * 64, kind=Finding.Kind.VULNERABILITY,
        source=Finding.Source.TRIVY, severity="high", external_id="CVE-2025-1234",
    )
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
        asset=asset, scan_run=scan, fingerprint="f" * 64, kind=Finding.Kind.VULNERABILITY,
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
