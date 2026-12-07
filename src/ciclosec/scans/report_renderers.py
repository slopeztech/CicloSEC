"""Render the shared report model without external network access."""

import csv
import io
import json
from typing import Literal

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from ciclosec.scans.report_presentation import (
    LIMITATION,
    SEVERITIES,
    advisory_url,
    recommendations,
    render_html,
    render_markdown,
    render_pdf,
)
from ciclosec.scans.reports import ReportError, ScanReport

ReportFormat = Literal["html", "pdf", "json", "csv", "xlsx", "markdown", "sarif"]
MAX_REPORT_BYTES = 1_000_000
FORMATS: dict[str, tuple[str, str]] = {
    "html": ("text/html; charset=utf-8", "html"),
    "pdf": ("application/pdf", "pdf"),
    "json": ("application/json", "json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    "markdown": ("text/markdown; charset=utf-8", "md"),
    "sarif": ("application/sarif+json", "sarif"),
}


def _spreadsheet_safe(value: object) -> object:
    if isinstance(value, str) and (
        value.startswith(("\t", "\r")) or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def _rows(report: ScanReport) -> list[list[object]]:
    rows: list[list[object]] = [
        [
            "type",
            "id",
            "scan_id",
            "asset_id",
            "status_or_kind",
            "source",
            "severity",
            "affected",
            "confidence",
            "advisory_id",
            "created_at",
            "started_at",
            "finished_at",
            "warning_count",
            "has_error",
            "start",
            "end",
            "affected_filter",
            "schema_version",
            "port",
            "port_state",
            "service",
            "product",
            "service_version",
            "detection",
            "check_name",
            "check_status",
            "check_value",
            "analysis_type",
            "diagnostic_messages",
            "source_finding_count",
            "source_duration_ms",
            "source_version",
            "source_diagnostic",
            "source_scope",
            "correlation_evidence",
        ]
    ]
    scope = report.scope
    rows.append(
        [
            "scope",
            "",
            scope.scan_id or "",
            scope.asset_id,
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            scope.start.isoformat() if scope.start else "",
            scope.end.isoformat() if scope.end else "",
            scope.affected_status or "",
            report.schema_version,
        ]
    )
    for scan in report.scans:
        rows.append(
            [
                "scan",
                scan.id,
                scan.id,
                scope.asset_id,
                scan.status,
                "",
                "",
                "",
                "",
                "",
                scan.created_at.isoformat(),
                scan.started_at.isoformat() if scan.started_at else "",
                scan.finished_at.isoformat() if scan.finished_at else "",
                scan.warning_count,
                scan.has_error,
                "",
                "",
                "",
                "",
            ]
        )
    for finding in report.findings:
        rows.append(
            [
                "finding",
                finding.id,
                finding.scan_id,
                scope.asset_id,
                finding.kind,
                finding.source,
                finding.severity,
                finding.affected_status,
                finding.confidence,
                finding.advisory_id or "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        )
    for row in rows[1:]:
        row.extend([""] * 10)
    for row, scan in zip(rows[2:], report.scans, strict=False):
        row[-1] = scan.analysis_type
    for port in report.ports:
        rows.append(
            [
                "port",
                "",
                port.scan_id,
                scope.asset_id,
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                port.port,
                port.state,
                port.service,
                port.product,
                port.version,
                port.detection,
                "",
                "",
                "",
                "",
            ]
        )
    for check in report.web_checks:
        rows.append(
            [
                "web_check",
                "",
                check.scan_id,
                scope.asset_id,
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                check.name,
                check.status,
                json.dumps(check.value, ensure_ascii=False, sort_keys=True),
                "",
            ]
        )
    for row in rows[1:]:
        row.append("")
    for row, scan in zip(rows[2:], report.scans, strict=False):
        row[-1] = "; ".join(scan.diagnostic_messages)
    for row in rows[1:]:
        row.extend([""] * 5)
    for scan in report.scans:
        for source in scan.sources:
            row = [""] * (len(rows[0]) - 1)
            for name, value in {
                "type": "source",
                "scan_id": scan.id,
                "asset_id": scope.asset_id,
                "source": source.source,
                "status_or_kind": source.status,
                "source_finding_count": source.finding_count,
                "source_duration_ms": source.duration_ms,
                "source_version": source.version,
                "source_diagnostic": source.diagnostic,
                "source_scope": source.scope,
            }.items():
                row[rows[0].index(name)] = value if value is not None else ""
            rows.append(row)
    for row in rows[1:]:
        row.append("")
    for row, finding in zip(rows[len(report.scans) + 2 :], report.findings, strict=False):
        if report._include_evidence:
            row[-1] = json.dumps(
                [item.model_dump() for item in finding.correlation_evidence],
                ensure_ascii=False,
                sort_keys=True,
            )
    if report._include_licenses:
        license_fields = [
            "license_scan_id",
            "license_component",
            "license_version",
            "license_expression",
            "license_status",
            "license_provenance",
            "license_source_location",
            "catalog_spdx_version",
            "catalog_attribution",
            "license_assessment_notice",
        ]
        rows[0].extend(license_fields)
        for row in rows[1:]:
            row.extend([""] * len(license_fields))
        for item in report.license_declarations:
            row = [""] * len(rows[0])
            row[0] = "license"
            for name, value in zip(
                license_fields,
                (
                    item.scan_id,
                    item.component,
                    item.version,
                    item.normalized_expression,
                    item.status,
                    item.provenance,
                    item.source_location,
                    item.catalog_spdx_version,
                    item.catalog_attribution,
                    report.license_assessment_notice or "",
                ),
                strict=True,
            ):
                row[rows[0].index(name)] = value
            rows.append(row)
    if report._include_project_metrics:
        metric_columns = (
            "project_metric_role",
            "project_metric_captured_at",
            "project_metric_project_version_id",
            "project_metric_coverage",
            "project_metric_values",
            "project_metric_delta",
        )
        rows[0].extend(metric_columns)
        for row in rows[1:]:
            row.extend([""] * len(metric_columns))
        trend = report.project_metric_trend
        metric_rows: list[
            tuple[str, str | None, int | None, str | None, str | None, str | None]
        ] = []
        if trend is None:
            metric_rows.append(("unavailable", None, None, None, None, None))
        else:
            for role, point in (("latest", trend.latest), ("previous", trend.previous)):
                if point is not None:
                    metric_rows.append(
                        (
                            role,
                            point.captured_at.isoformat(),
                            point.project_version_id,
                            json.dumps(
                                point.coverage.model_dump(mode="json"),
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                            json.dumps(
                                point.metrics.model_dump(mode="json"),
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                            "",
                        )
                    )
            metric_rows.append(
                (
                    "delta",
                    None,
                    trend.project_version_id,
                    "",
                    "",
                    json.dumps(
                        trend.delta.model_dump(mode="json") if trend.delta is not None else None,
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                )
            )
        for values in metric_rows:
            row = [""] * len(rows[0])
            row[0] = "project_metric"
            for name, value in zip(metric_columns, values, strict=True):
                row[rows[0].index(name)] = value if value is not None else ""
            rows.append(row)
    return rows


def _sarif(report: ScanReport) -> dict[str, object]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CicloSec"}},
                "results": [
                    {
                        "ruleId": "ciclosec/" + finding.kind,
                        "level": (
                            "error"
                            if finding.severity in {"critical", "high"}
                            else "warning"
                            if finding.severity == "medium"
                            else "note"
                            if finding.severity in {"low", "informational"}
                            else "none"
                        ),
                        "message": {
                            "text": (
                                f"Finding {finding.id}: {finding.kind}, {finding.severity}, "
                                f"{finding.affected_status}."
                            )
                        },
                        "properties": finding.model_dump(),
                    }
                    for finding in report.findings
                ],
                "properties": {
                    "schema_version": report.schema_version,
                    "scope": report.scope.model_dump(mode="json"),
                    "scans": [scan.model_dump(mode="json") for scan in report.scans],
                    "ports": [port.model_dump(mode="json") for port in report.ports],
                    "web_checks": [check.model_dump(mode="json") for check in report.web_checks],
                    "license_declarations": [
                        item.model_dump(mode="json") for item in report.license_declarations
                    ],
                    "license_assessment_notice": report.license_assessment_notice,
                    "project_metric_trend": (
                        report.project_metric_trend.model_dump(mode="json")
                        if report.project_metric_trend is not None
                        else None
                    ),
                },
            }
        ],
    }


def render_report(report: ScanReport, format: ReportFormat) -> bytes:
    """Render a report and enforce the same output byte limit in every channel."""
    rows = _rows(report)
    if format == "json":
        data = report.model_dump_json(indent=2).encode("utf-8")
    elif format == "sarif":
        data = json.dumps(_sarif(report), ensure_ascii=False, indent=2).encode("utf-8")
    elif format == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerows([[_spreadsheet_safe(cell) for cell in row] for row in rows])
        data = output.getvalue().encode("utf-8")
    elif format == "xlsx":
        book = Workbook()
        sheet = book.active
        assert sheet is not None
        sheet.title = "Report"
        if report._include_packages:
            rows[0][19:19] = ["package_name", "package_version"]
            for row in rows[1:]:
                details = (
                    report._package_details.get(row[1], ("", ""))
                    if row[0] == "finding" and isinstance(row[1], int)
                    else ("", "")
                )
                row[19:19] = details
        for row in rows:
            sheet.append([_spreadsheet_safe(cell) for cell in row])
        for row_number, finding in enumerate(report.findings, start=len(report.scans) + 3):
            url = advisory_url(finding.advisory_id)
            if url:
                sheet.cell(row_number, 10).hyperlink = url
                sheet.cell(row_number, 10).style = "Hyperlink"
        sheet.freeze_panes = "C2"
        sheet.auto_filter.ref = sheet.dimensions
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="173B57")
            cell.alignment = Alignment(wrap_text=True)
        for index, header in enumerate(rows[0], start=1):
            sheet.column_dimensions[get_column_letter(index)].width = min(
                32, max(14, len(str(header)) + 3)
            )
        summary = book.create_sheet("Resumen")
        summary.append(["Informe de seguridad", "CicloSec"])
        summary.append(["Activo", report.scope.asset_id])
        summary.append(["Escaneo", report.scope.scan_id or "todos los seleccionados"])
        summary.append(["Desde", report.scope.start.isoformat() if report.scope.start else "—"])
        summary.append(
            ["Hasta exclusivo", report.scope.end.isoformat() if report.scope.end else "—"]
        )
        summary.append(["Filtro de afectación", report.scope.affected_status or "todos"])
        summary.append(["Escaneos", len(report.scans)])
        summary.append(["Hallazgos", len(report.findings)])
        summary.append(["Observaciones TCP", len(report.ports)])
        summary.append(["Comprobaciones web", len(report.web_checks)])
        summary.append(["Declaraciones de licencia", len(report.license_declarations)])
        summary.append(
            ["Detalle de paquetes", "incluido" if report._include_packages else "omitido"]
        )
        summary.append(
            ["Evidencia de correlación", "incluida" if report._include_evidence else "omitida"]
        )
        summary.append(
            ["Detalle de licencias", "incluido" if report._include_licenses else "omitido"]
        )
        summary.append(
            [
                "Métricas de proyecto",
                "incluidas" if report._include_project_metrics else "omitidas",
            ]
        )
        if report._include_project_metrics:
            summary.append(
                [
                    "Instantánea más reciente",
                    (
                        report.project_metric_trend.latest.captured_at.isoformat()
                        if report.project_metric_trend is not None
                        else "sin datos"
                    ),
                ]
            )
        if report.license_assessment_notice:
            summary.append(["Nota de licencias", report.license_assessment_notice])
        for severity in SEVERITIES:
            summary.append([severity, sum(f.severity == severity for f in report.findings)])
        summary.append(["Limitaciones", LIMITATION])
        for item in recommendations(report):
            summary.append(["Recomendación", item])
        summary.column_dimensions["A"].width = 25
        summary.column_dimensions["B"].width = 85
        summary.freeze_panes = "A2"
        for cell in summary[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="173B57")
        for row in summary.iter_rows(min_row=2):
            row[0].font = Font(bold=True)
            row[1].alignment = Alignment(wrap_text=True, vertical="top")
            if row[0].value in {"Limitaciones", "Recomendación"}:
                summary.row_dimensions[row[0].row].height = 45
        stream = io.BytesIO()
        book.save(stream)
        data = stream.getvalue()
    elif format == "html":
        data = render_html(report)
    elif format == "markdown":
        data = render_markdown(report)
    elif format == "pdf":
        data = render_pdf(report)
    else:
        raise ReportError("Unsupported report format.")
    if len(data) > MAX_REPORT_BYTES:
        raise ReportError("Report exceeds the output size limit; narrow the scope.")
    return data
