"""Render the shared report model without external network access."""

import csv
import io
import json
from html import escape
from typing import Literal

from openpyxl import Workbook
from reportlab.pdfgen import canvas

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
            "type", "id", "scan_id", "asset_id", "status_or_kind", "source", "severity",
            "affected", "confidence", "advisory_id", "created_at", "started_at", "finished_at",
            "warning_count", "has_error", "start", "end", "affected_filter", "schema_version",
        ]
    ]
    scope = report.scope
    rows.append([
        "scope", "", scope.scan_id or "", scope.asset_id, "", "", "", "", "", "", "", "",
        "", "", "", scope.start.isoformat() if scope.start else "",
        scope.end.isoformat() if scope.end else "", scope.affected_status or "",
        report.schema_version,
    ])
    for scan in report.scans:
        rows.append([
            "scan", scan.id, scan.id, scope.asset_id, scan.status, "", "", "", "", "",
            scan.created_at.isoformat(),
            scan.started_at.isoformat() if scan.started_at else "",
            scan.finished_at.isoformat() if scan.finished_at else "",
            scan.warning_count, scan.has_error, "", "", "", "",
        ])
    for finding in report.findings:
        rows.append([
            "finding", finding.id, finding.scan_id, scope.asset_id, finding.kind, finding.source,
            finding.severity, finding.affected_status, finding.confidence,
            finding.advisory_id or "", "", "", "", "", "", "", "", "", "",
        ])
    return rows


def _sarif(report: ScanReport) -> dict[str, object]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CicloSec"}},
            "results": [
                {
                    "ruleId": "ciclosec/" + finding.kind,
                    "level": (
                        "error" if finding.severity in {"critical", "high"} else
                        "warning" if finding.severity == "medium" else
                        "note" if finding.severity in {"low", "informational"} else "none"
                    ),
                    "message": {"text": (
                        f"Finding {finding.id}: {finding.kind}, {finding.severity}, "
                        f"{finding.affected_status}."
                    )},
                    "properties": finding.model_dump(),
                }
                for finding in report.findings
            ],
            "properties": {
                "schema_version": report.schema_version,
                "scope": report.scope.model_dump(mode="json"),
                "scans": [scan.model_dump(mode="json") for scan in report.scans],
            },
        }],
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
        for row in rows:
            sheet.append([_spreadsheet_safe(cell) for cell in row])
        stream = io.BytesIO()
        book.save(stream)
        data = stream.getvalue()
    elif format == "html":
        cells = "".join(
            "<tr>" + "".join(f"<td>{escape(str(cell))}</td>" for cell in row) + "</tr>"
            for row in rows
        )
        data = (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<title>CicloSec report</title></head><body>"
            f"<h1>Asset {report.scope.asset_id} report</h1><table>{cells}</table></body></html>"
        ).encode()
    elif format == "markdown":
        lines = [f"# Asset {report.scope.asset_id} report", ""]
        lines.extend("| " + " | ".join(str(cell) for cell in row) + " |" for row in rows[:1])
        lines.append("| " + " | ".join("---" for _ in rows[0]) + " |")
        lines.extend("| " + " | ".join(str(cell) for cell in row) + " |" for row in rows[1:])
        data = ("\n".join(lines) + "\n").encode("utf-8")
    elif format == "pdf":
        stream = io.BytesIO()
        pdf = canvas.Canvas(stream)
        pdf.setTitle("CicloSec report")
        y = 800
        pdf.drawString(40, y, f"Asset {report.scope.asset_id} report")
        for row in rows[1:]:
            fields = [
                f"{key}: {value}" for key, value in zip(rows[0], row, strict=True)
                if value != ""
            ]
            for field in fields:
                y -= 14
                if y < 40:
                    pdf.showPage()
                    y = 800
                pdf.drawString(40, y, field)
            y -= 8
        pdf.save()
        data = stream.getvalue()
    else:
        raise ReportError("Unsupported report format.")
    if len(data) > MAX_REPORT_BYTES:
        raise ReportError("Report exceeds the output size limit; narrow the scope.")
    return data
