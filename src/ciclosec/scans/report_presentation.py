"""Human-readable report presentation, based only on the bounded report snapshot."""

import base64
import hashlib
import io
import json
import re
from collections import Counter
from html import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Flowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ciclosec.scans.reports import ReportFinding, ScannerCoverage, ScanReport

HTML_STYLE = """
body{font:15px/1.5 system-ui,sans-serif;color:#14243a;background:#f2f5f9;margin:0}
main{max-width:1100px;margin:auto;padding:2rem}h1,h2{color:#102b46}
header,.panel{background:white;border:1px solid #d6e0ea;border-radius:10px;
padding:1.3rem;margin-bottom:1rem}
header{border-top:6px solid #147d92}.metrics{display:flex;flex-wrap:wrap;gap:1rem}
.metric{background:#e8f4f6;padding:.8rem 1rem;border-radius:6px;min-width:9rem}
.metric strong{display:block;font-size:1.5rem}.note{border-left:4px solid #d99a21;padding-left:1rem}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{text-align:left;padding:.55rem;border-bottom:1px solid #dce5ed;vertical-align:top}
th{background:#eaf1f6}a{color:#075e80} .table-wrap{overflow-x:auto}
@media print{body{background:white}main{padding:0}.panel,header{break-inside:avoid}}
""".strip()
HTML_STYLE_HASH = base64.b64encode(hashlib.sha256(HTML_STYLE.encode()).digest()).decode()

SEVERITIES = ("critical", "high", "medium", "low", "informational", "unknown")
LIMITATION = (
    "Los hallazgos son registros de los escaneos seleccionados, no necesariamente el estado "
    "actual. Un mismo hallazgo puede aparecer varias veces. La ausencia de hallazgos no "
    "demuestra ausencia de vulnerabilidades ni cobertura completa."
)
PORT_LIMITATION = (
    "Las observaciones TCP no son vulnerabilidades. Una detección «table» es una estimación; "
    "«probed» procede de sondas activas. Un escaneo incompleto puede no cubrir todos los puertos."
)


def _text(value: object) -> str:
    # XML/HTML and PDF paragraph parsers cannot safely process control characters.
    return "".join(c if c in "\t\n\r" or ord(c) >= 32 else " " for c in str(value))


def _html(value: object) -> str:
    return escape(_text(value), quote=True)


def _pdf_text(value: str) -> str:
    return "".join(
        char if char.encode("cp1252", errors="ignore") else char.encode("unicode_escape").decode()
        for char in _text(value)
    )


def advisory_url(identifier: str | None) -> str | None:
    if identifier and re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier, re.IGNORECASE):
        return "https://nvd.nist.gov/vuln/detail/" + identifier.upper()
    if identifier and re.fullmatch(
        r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
        r"-[23456789cfghjmpqrvwx]{4}",
        identifier,
        re.IGNORECASE,
    ):
        return "https://github.com/advisories/" + identifier.upper()
    return None


def recommendations(report: ScanReport) -> list[str]:
    result = []
    if not report.scans:
        result.append("No hay escaneos en este alcance; ejecuta uno antes de evaluar la cobertura.")
    if any(
        scan.status != "succeeded" or scan.warning_count or scan.has_error for scan in report.scans
    ):
        result.append(
            "Revisa los estados, errores y avisos en el historial y repite los escaneos "
            "incompletos antes de concluir que la cobertura es suficiente."
        )
    if any(f.kind == "vulnerability" for f in report.findings):
        result.append(
            "Prioriza las vulnerabilidades críticas y altas, verifica su afectación y consulta "
            "el aviso del proveedor; valida una actualización o mitigación y vuelve a escanear."
        )
    if any(f.kind == "secret" for f in report.findings):
        result.append(
            "Revisa los posibles secretos en CicloSec; si están activos, revócalos o rótalos "
            "y elimina su exposición siguiendo el procedimiento de respuesta a incidentes."
        )
    if any(f.kind == "code_quality" for f in report.findings):
        result.append(
            "Revisa los avisos de calidad de código y corrige los errores aplicables; "
            "no representan por sí solos vulnerabilidades confirmadas."
        )
    if any(f.kind == "code_security" for f in report.findings):
        result.append(
            "Revisa los posibles problemas de seguridad del código en su contexto; "
            "una coincidencia SAST no confirma por sí sola una vulnerabilidad explotable."
        )
    if any(f.affected_status in {"potential", "pending_verification"} for f in report.findings):
        result.append(
            "Confirma los hallazgos potenciales o pendientes con el inventario y el contexto "
            "del activo; no los trates como afectados confirmados sin comprobarlos."
        )
    if not report.findings:
        result.append(
            "Revisa los filtros y la cobertura de los escáneres; cero hallazgos no es una "
            "garantía de seguridad."
        )
    return result


def _scope(report: ScanReport) -> list[str]:
    s = report.scope
    return [
        f"Activo: {s.asset_id} | Escaneo: {s.scan_id if s.scan_id else 'todos los seleccionados'}",
        f"Desde: {s.start.isoformat() if s.start else 'sin límite'} | "
        f"Hasta (exclusivo): {s.end.isoformat() if s.end else 'sin límite'}",
        f"Filtro de afectación: {s.affected_status or 'todos'} | "
        f"Detalle de paquetes: {'incluido' if report._include_packages else 'omitido'}",
        f"Evidencia de correlación: {'incluida' if report._include_evidence else 'omitida'} | "
        f"Licencias: {'incluidas' if report._include_licenses else 'omitidas'}",
    ]


def _scan_dates(created: object, started: object, finished: object) -> str:
    return f"Creado: {created} | Inicio: {started or '—'} | Fin: {finished or '—'}"


def _finding_values(report: ScanReport, finding: ReportFinding) -> list[str]:
    values = [
        str(finding.id),
        str(finding.scan_id),
        finding.kind,
        finding.source,
        finding.severity,
        finding.affected_status,
        finding.confidence,
        finding.advisory_id or "—",
    ]
    if report._include_packages:
        name, version = report._package_details.get(finding.id, ("", ""))
        values.extend([name or "—", version or "—"])
    if report._include_evidence:
        values.append(
            json.dumps(
                [item.model_dump() for item in finding.correlation_evidence],
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    return values


def _headers(report: ScanReport) -> list[str]:
    headers = ["ID", "Escaneo", "Tipo", "Origen", "Severidad", "Afectación", "Confianza", "Aviso"]
    if report._include_packages:
        headers.extend(["Paquete", "Versión"])
    if report._include_evidence:
        headers.append("Evidencia de correlación")
    return headers


def _project_metric_summary(
    report: ScanReport,
) -> tuple[str, str, list[tuple[str, str, str]]] | None:
    if not report._include_project_metrics:
        return None
    trend = report.project_metric_trend
    if trend is None:
        return (
            "Proyecto",
            "No hay instantáneas de métricas disponibles para este alcance.",
            [],
        )

    def display(value: int | float | None, *, delta: bool = False) -> str:
        if value is None:
            return "—"
        if delta and value > 0:
            return f"+{value:g}"
        return f"{value:g}"

    latest = trend.latest
    previous_date = (
        trend.previous.captured_at.isoformat()
        if trend.previous is not None
        else "sin captura previa"
    )
    scope = (
        f"Versión #{latest.project_version_id}"
        if latest.project_version_id is not None
        else "Proyecto completo"
    )
    coverage = (
        f"{latest.coverage.included_assets}/{latest.coverage.enabled_assets} activos incluidos; "
        f"{'completa' if latest.coverage.complete else 'parcial'}; "
        f"capturada {latest.captured_at.isoformat()}; anterior {previous_date}"
    )
    current = latest.metrics
    delta = trend.delta
    rows = [
        (
            "Componentes",
            current.components.occurrences,
            delta.components.occurrences if delta else None,
        ),
        (
            "Componentes únicos",
            current.components.unique_components,
            delta.components.unique_components if delta else None,
        ),
        (
            "Vulnerabilidades",
            current.vulnerabilities.total,
            delta.vulnerabilities.total if delta else None,
        ),
        (
            "Evaluaciones de riesgo",
            current.risk.assessments,
            delta.risk.assessments if delta else None,
        ),
        (
            "Puntuación media de riesgo",
            current.risk.mean_score,
            delta.risk.mean_score if delta else None,
        ),
        (
            "Infracciones de política",
            current.policy_violations.total,
            delta.policy_violations.total if delta else None,
        ),
    ]
    return (
        scope,
        coverage,
        [(name, display(value), display(change, delta=True)) for name, value, change in rows],
    )


def _coverage_line(scan_id: int, source: ScannerCoverage) -> str:
    return (
        f"#{scan_id} | {source.source} | {source.status} | "
        f"hallazgos: {source.finding_count if source.finding_count is not None else '—'} | "
        f"duración ms: {source.duration_ms if source.duration_ms is not None else '—'} | "
        f"versión: {source.version or '—'} | diagnóstico: {source.diagnostic or '—'} | "
        f"alcance: {source.scope or '—'}"
    )


def render_html(report: ScanReport) -> bytes:
    counts = Counter(f.severity for f in report.findings)
    metrics = "".join(
        f'<div class="metric"><strong>{counts[severity]}</strong>{_html(severity)}</div>'
        for severity in SEVERITIES
    )
    scans = "".join(
        f"<tr><td>{s.id}</td><td>{_html(s.status)}</td><td>{_html(s.created_at.isoformat())}</td>"
        f"<td>{_html(s.started_at.isoformat() if s.started_at else '—')}</td>"
        f"<td>{_html(s.finished_at.isoformat() if s.finished_at else '—')}</td>"
        f"<td>{s.warning_count}</td><td>{'sí' if s.has_error else 'no'}</td>"
        f"<td>{_html(s.analysis_type)}</td><td>{_html('; '.join(s.diagnostic_messages))}</td></tr>"
        for s in report.scans
    )
    rows = []
    for finding in report.findings:
        values = _finding_values(report, finding)
        url = advisory_url(finding.advisory_id)
        cells = [f"<td>{_html(value)}</td>" for value in values]
        if url:
            cells[7] = f'<td><a href="{_html(url)}" rel="noreferrer">{_html(values[7])}</a></td>'
        rows.append("<tr>" + "".join(cells) + "</tr>")
    ports = "".join(
        "<tr>"
        + "".join(
            f"<td>{_html(value)}</td>"
            for value in (
                port.scan_id,
                port.port,
                port.state,
                port.service,
                port.product,
                port.version,
                port.detection,
            )
        )
        + "</tr>"
        for port in report.ports
    )
    web_checks = "".join(
        "<tr>"
        + "".join(
            f"<td>{_html(value)}</td>"
            for value in (
                check.scan_id,
                check.name,
                check.status,
                json.dumps(check.value, ensure_ascii=False, sort_keys=True),
            )
        )
        + "</tr>"
        for check in report.web_checks
    )
    licenses = "".join(
        "<tr>"
        + "".join(
            f"<td>{_html(value)}</td>"
            for value in (
                item.scan_id,
                item.component,
                item.version,
                item.normalized_expression or "—",
                item.status,
                item.provenance,
                item.source_location,
                item.catalog_spdx_version,
                item.catalog_attribution,
            )
        )
        + "</tr>"
        for item in report.license_declarations
    )
    trend = _project_metric_summary(report)
    project_metrics = ""
    if trend is not None:
        scope, coverage, metric_rows = trend
        if metric_rows:
            table_rows = "".join(
                f"<tr><td>{_html(name)}</td><td>{_html(value)}</td><td>{_html(delta)}</td></tr>"
                for name, value, delta in metric_rows
            )
            content = (
                f"<p>{_html(scope)} · {_html(coverage)}</p>"
                '<div class="table-wrap"><table><thead><tr>'
                "<th>Métrica</th><th>Valor actual</th><th>Diferencia</th>"
                f"</tr></thead><tbody>{table_rows}</tbody></table></div>"
            )
        else:
            content = f"<p>{_html(coverage)}</p>"
        project_metrics = (
            f'<section class="panel"><h2>Tendencia del proyecto</h2>{content}</section>'
        )
    return (
        '<!doctype html><html lang="es"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Informe CicloSec</title><style>{HTML_STYLE}</style></head><body><main>"
        f"<header><h1>Informe de seguridad</h1><p>{len(report.scans)} escaneos · "
        f"{len(report.findings)} hallazgos</p>"
        + "".join(f"<div>{_html(line)}</div>" for line in _scope(report))
        + '</header><section class="panel"><h2>Resumen por severidad</h2>'
        f'<div class="metrics">{metrics}</div><p class="note">{_html(LIMITATION)}</p></section>'
        '<section class="panel"><h2>Recomendaciones</h2><ul>'
        + "".join(f"<li>{_html(item)}</li>" for item in recommendations(report))
        + "</ul></section>"
        + project_metrics
        + '<section class="panel"><h2>Escaneos</h2><div class="table-wrap">'
        "<table><thead><tr><th>ID</th><th>Estado</th><th>Creado</th><th>Inicio</th>"
        "<th>Fin</th><th>Avisos</th>"
        f"<th>Error</th><th>Tipo</th><th>Diagnóstico</th></tr></thead>"
        f"<tbody>{scans}</tbody></table></div></section>"
        '<section class="panel"><h2>Cobertura por fuente</h2><ul>'
        + "".join(
            f"<li>{_html(_coverage_line(scan.id, source))}</li>"
            for scan in report.scans
            for source in scan.sources
        )
        + "</ul></section>"
        '<section class="panel"><h2>Hallazgos</h2><div class="table-wrap"><table><thead><tr>'
        + "".join(f"<th>{_html(header)}</th>" for header in _headers(report))
        + "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div></section>"
        + (
            '<section class="panel"><h2>Observaciones TCP</h2>'
            f'<p>{_html(PORT_LIMITATION)}</p><div class="table-wrap"><table><thead><tr>'
            "<th>Escaneo</th><th>Puerto</th><th>Estado</th><th>Servicio</th>"
            "<th>Producto</th><th>Versión</th><th>Detección</th>"
            f"</tr></thead><tbody>{ports}</tbody></table></div></section>"
            if any(scan.analysis_type == "tcp" for scan in report.scans)
            else ""
        )
        + (
            '<section class="panel"><h2>Comprobaciones web</h2>'
            '<div class="table-wrap"><table><thead><tr><th>Escaneo</th><th>Comprobación</th>'
            "<th>Estado</th><th>Resultado</th>"
            f"</tr></thead><tbody>{web_checks}</tbody></table></div></section>"
            if report.web_checks
            else ""
        )
        + (
            '<section class="panel"><h2>Licencias declaradas</h2>'
            "<p>La clasificación refleja sintaxis e identificadores; no es una conclusión jurídica."
            "</p>"
            '<div class="table-wrap"><table><thead><tr><th>Escaneo</th><th>Componente</th>'
            "<th>Versión</th><th>Expresión</th><th>Estado</th><th>Procedencia</th>"
            "<th>Ubicación</th><th>Catálogo</th><th>Atribución</th></tr></thead>"
            f"<tbody>{licenses}</tbody></table></div></section>"
            if report._include_licenses
            else ""
        )
        + "</main></body></html>"
    ).encode("utf-8")


def _markdown(value: object) -> str:
    text = _html(value).replace("\\", "\\\\").replace("|", "\\|")
    text = text.replace("\r", " ").replace("\n", " ")
    return re.sub(r"([`*_{}\[\]()!#<>])", r"\\\1", text)


def render_markdown(report: ScanReport) -> bytes:
    counts = Counter(f.severity for f in report.findings)
    lines = ["# Informe de seguridad · CicloSec", ""]
    lines.extend(f"- {_markdown(line)}" for line in _scope(report))
    lines.extend(
        [
            "",
            "## Resumen",
            "",
            f"- Escaneos: {len(report.scans)}",
            f"- Hallazgos: {len(report.findings)}",
        ]
    )
    lines.extend(f"- {_markdown(severity)}: {counts[severity]}" for severity in SEVERITIES)
    lines.extend(["", _markdown(LIMITATION), "", "## Recomendaciones", ""])
    lines.extend(f"- {_markdown(item)}" for item in recommendations(report))
    trend = _project_metric_summary(report)
    if trend is not None:
        scope, coverage, metric_rows = trend
        lines.extend(["", "## Tendencia del proyecto", ""])
        if metric_rows:
            lines.extend(
                [
                    f"- {_markdown(scope)} · {_markdown(coverage)}",
                    "",
                    "| Métrica | Valor actual | Diferencia |",
                    "| --- | ---: | ---: |",
                ]
            )
            lines.extend(
                f"| {_markdown(name)} | {_markdown(value)} | {_markdown(delta)} |"
                for name, value, delta in metric_rows
            )
        else:
            lines.append(_markdown(coverage))
    lines.extend(
        [
            "",
            "## Escaneos",
            "",
            "| ID | Estado | Creado | Inicio | Fin | Avisos | Error | Tipo | Diagnóstico |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for scan in report.scans:
        lines.append(
            f"| {scan.id} | {_markdown(scan.status)} | {scan.created_at.isoformat()} | "
            f"{scan.started_at.isoformat() if scan.started_at else '—'} | "
            f"{scan.finished_at.isoformat() if scan.finished_at else '—'} | "
            f"{scan.warning_count} | {'sí' if scan.has_error else 'no'} | "
            f"{_markdown(scan.analysis_type)} | {_markdown('; '.join(scan.diagnostic_messages))} |"
        )
    lines.extend(["", "## Cobertura por fuente", ""])
    lines.extend(
        f"- {_markdown(_coverage_line(scan.id, source))}"
        for scan in report.scans
        for source in scan.sources
    )
    headers = _headers(report)
    lines.extend(
        [
            "",
            "## Hallazgos",
            "",
            "| " + " | ".join(headers) + " |",
            "| " + " | ".join("---" for _ in headers) + " |",
        ]
    )
    for finding in report.findings:
        values = [_markdown(value) for value in _finding_values(report, finding)]
        url = advisory_url(finding.advisory_id)
        if url:
            values[7] = f"[{values[7]}]({url})"
        lines.append("| " + " | ".join(values) + " |")
    if any(scan.analysis_type == "tcp" for scan in report.scans):
        lines.extend(
            [
                "",
                "## Observaciones TCP",
                "",
                _markdown(PORT_LIMITATION),
                "",
                "| Escaneo | Puerto | Estado | Servicio | Producto | Versión | Detección |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for port in report.ports:
            lines.append(
                "| "
                + " | ".join(
                    _markdown(value)
                    for value in (
                        port.scan_id,
                        port.port,
                        port.state,
                        port.service,
                        port.product,
                        port.version,
                        port.detection,
                    )
                )
                + " |"
            )
    if report.web_checks:
        lines.extend(
            [
                "",
                "## Comprobaciones web",
                "",
                "| Escaneo | Comprobación | Estado | Resultado |",
                "| --- | --- | --- | --- |",
            ]
        )
        for check in report.web_checks:
            lines.append(
                "| "
                + " | ".join(
                    _markdown(value)
                    for value in (
                        check.scan_id,
                        check.name,
                        check.status,
                        json.dumps(check.value, ensure_ascii=False, sort_keys=True),
                    )
                )
                + " |"
            )
    if report._include_licenses:
        lines.extend(
            [
                "",
                "## Licencias declaradas",
                "",
                "La clasificación refleja sintaxis e identificadores; "
                "no es una conclusión jurídica.",
                "",
                "| Escaneo | Componente | Versión | Expresión | Estado | Procedencia | "
                "Ubicación | Catálogo | Atribución |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in report.license_declarations:
            lines.append(
                "| "
                + " | ".join(
                    _markdown(value)
                    for value in (
                        item.scan_id,
                        item.component,
                        item.version,
                        item.normalized_expression or "—",
                        item.status,
                        item.provenance,
                        item.source_location,
                        item.catalog_spdx_version,
                        item.catalog_attribution,
                    )
                )
                + " |"
            )
    return ("\n".join(lines) + "\n").encode("utf-8")


def render_pdf(report: ScanReport) -> bytes:
    stream = io.BytesIO()
    doc = SimpleDocTemplate(
        stream,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="CicloSec - Informe de seguridad",
    )
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            textColor=colors.HexColor("#102b46"),
            alignment=0,
            spaceAfter=12,
        )
    )
    styles.add(
        ParagraphStyle(
            name="ReportBody",
            parent=styles["BodyText"],
            leading=13,
            spaceAfter=5,
            wordWrap="CJK",
        )
    )
    styles.add(
        ParagraphStyle(
            name="ReportMetric",
            parent=styles["BodyText"],
            alignment=TA_CENTER,
            leading=14,
        )
    )
    body = styles["ReportBody"]
    story: list[Flowable] = [Paragraph("Informe de seguridad", styles["ReportTitle"])]
    story.extend(Paragraph(_html(line), body) for line in _scope(report))
    story.append(Spacer(1, 5 * mm))
    counts = Counter(f.severity for f in report.findings)
    metrics = [
        [
            Paragraph(f"<b>{counts[s]}</b><br/>{_html(s)}", styles["ReportMetric"])
            for s in SEVERITIES
        ]
    ]
    table = Table(metrics, colWidths=[doc.width / len(SEVERITIES)] * len(SEVERITIES))
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#e8f4f6")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#c5dbe2")),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.extend(
        [
            table,
            Spacer(1, 5 * mm),
            Paragraph(_html(LIMITATION), body),
            Paragraph("Recomendaciones", styles["Heading2"]),
        ]
    )
    story.extend(Paragraph("• " + _html(item), body) for item in recommendations(report))
    trend = _project_metric_summary(report)
    if trend is not None:
        scope, coverage, metric_rows = trend
        story.append(Paragraph("Tendencia del proyecto", styles["Heading2"]))
        if metric_rows:
            story.append(Paragraph(f"{_html(scope)} · {_html(coverage)}", body))
            trend_table = Table(
                [
                    [
                        Paragraph("<b>Métrica</b>", body),
                        Paragraph("<b>Valor actual</b>", body),
                        Paragraph("<b>Diferencia</b>", body),
                    ],
                    *[[Paragraph(_html(value), body) for value in row] for row in metric_rows],
                ],
                colWidths=[doc.width * 0.5, doc.width * 0.25, doc.width * 0.25],
                repeatRows=1,
            )
            trend_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eaf1f6")),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d6e0ea")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(trend_table)
        else:
            story.append(Paragraph(_html(coverage), body))
    story.append(Paragraph(f"Escaneos ({len(report.scans)})", styles["Heading2"]))
    for scan in report.scans:
        story.append(
            Paragraph(
                _html(
                    f"#{scan.id} | {scan.status} | {scan.analysis_type} | "
                    f"avisos: {scan.warning_count} | "
                    f"error: {'sí' if scan.has_error else 'no'} | "
                    + _scan_dates(
                        scan.created_at.isoformat(),
                        scan.started_at.isoformat() if scan.started_at else None,
                        scan.finished_at.isoformat() if scan.finished_at else None,
                    )
                ),
                body,
            )
        )
        story.extend(Paragraph(_html(message), body) for message in scan.diagnostic_messages)
        story.extend(
            Paragraph(_html(_coverage_line(scan.id, source)), body) for source in scan.sources
        )
    story.append(Paragraph(f"Hallazgos ({len(report.findings)})", styles["Heading2"]))
    for finding in report.findings:
        values = _finding_values(report, finding)
        url = advisory_url(finding.advisory_id)
        advisory = _html(values[7])
        if url:
            advisory = f'<link href="{_html(url)}" color="#075e80">{advisory}</link>'
        text = (
            f"<b>#{finding.id} · {_html(finding.severity)} · {_html(finding.kind)}</b> "
            f"| Escaneo {finding.scan_id} | {advisory}<br/>"
            f"Origen: {_html(finding.source)} | Afectación: {_html(finding.affected_status)} "
            f"| Confianza: {_html(finding.confidence)}"
        )
        if report._include_packages:
            text += (
                f"<br/>Paquete: {_html(_pdf_text(values[8]))} | "
                f"Versión: {_html(_pdf_text(values[9]))}"
            )
        if report._include_evidence:
            text += f"<br/>Evidencia: {_html(values[-1])}"
        story.append(Paragraph(text, body))
    if any(scan.analysis_type == "tcp" for scan in report.scans):
        story.append(Paragraph(f"Observaciones TCP ({len(report.ports)})", styles["Heading2"]))
        story.append(Paragraph(_html(PORT_LIMITATION), body))
        for port in report.ports:
            text = (
                f"Escaneo {port.scan_id} | Puerto {port.port} | {_html(_pdf_text(port.state))} "
                f"| Servicio: {_html(_pdf_text(port.service))} "
                f"| Producto: {_html(_pdf_text(port.product))} "
                f"| Versión: {_html(_pdf_text(port.version))} "
                f"| Detección: {_html(_pdf_text(port.detection))}"
            )
            story.append(Paragraph(text, body))
    if report.web_checks:
        story.append(
            Paragraph(f"Comprobaciones web ({len(report.web_checks)})", styles["Heading2"])
        )
        for check in report.web_checks:
            result = json.dumps(check.value, ensure_ascii=False, sort_keys=True)
            story.append(
                Paragraph(
                    f"Escaneo {check.scan_id} | {_html(check.name)} | {_html(check.status)} | "
                    f"{_html(_pdf_text(result))}",
                    body,
                )
            )
    if report._include_licenses:
        story.append(
            Paragraph(
                f"Licencias declaradas ({len(report.license_declarations)})",
                styles["Heading2"],
            )
        )
        story.append(
            Paragraph(
                "La clasificación refleja sintaxis e identificadores; "
                "no es una conclusión jurídica.",
                body,
            )
        )
        for item in report.license_declarations:
            story.append(
                Paragraph(
                    f"Escaneo {item.scan_id} | {_html(_pdf_text(item.component))} "
                    f"{_html(_pdf_text(item.version))} | "
                    f"Expresión: {_html(_pdf_text(item.normalized_expression or '—'))} | "
                    f"Estado: {_html(item.status)} | Procedencia: {_html(item.provenance)} | "
                    f"Ubicación: {_html(_pdf_text(item.source_location))} | "
                    f"SPDX {item.catalog_spdx_version} · "
                    f"{_html(_pdf_text(item.catalog_attribution))}",
                    body,
                )
            )

    def footer(canvas: object, document: SimpleDocTemplate) -> None:
        # ReportLab's canvas is passed by the document template.
        from reportlab.pdfgen.canvas import Canvas

        assert isinstance(canvas, Canvas)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52677b"))
        canvas.drawString(18 * mm, 10 * mm, "CicloSec · Informe local")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, str(document.page))

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return stream.getvalue()
