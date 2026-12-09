"""Authenticated server-rendered CicloSec dashboard."""

from typing import Any

from django import forms
from django.contrib.auth.decorators import login_required
from django.db import connection, transaction
from django.db.models import Count, Exists, F, OuterRef, Q, Subquery
from django.db.models.functions import Coalesce
from django.http import HttpRequest, HttpResponse, QueryDict
from django.shortcuts import render
from django.utils.translation import gettext, gettext_lazy, gettext_noop
from django.views.decorators.cache import never_cache

from ciclosec.assets.access import visible_findings, visible_scans
from ciclosec.assets.models import Asset
from ciclosec.common.settings_service import get_effective_config
from ciclosec.findings.models import Finding, FindingDecision, RiskAssessment
from ciclosec.findings.services import latest_finding_observations
from ciclosec.intelligence.models import (
    AdvisoryRecord,
    IntelligenceSource,
    ManualSyncRequest,
    SyncRun,
    VulnerabilityAlias,
)
from ciclosec.scans.models import ScanRun
from ciclosec.web.labels import (
    AFFECTED_STATUS_CHOICES,
    ASSET_ENVIRONMENT_LABELS,
    ASSET_EXPOSURE_LABELS,
    ASSET_KIND_LABELS,
    PROVIDER_LABELS,
    display_label,
)
from ciclosec.web.services import (
    ASSET_PAGE_SIZE,
    FINDING_PAGE_SIZE,
    SCAN_PAGE_SIZE,
    get_dashboard_summary,
)


class DashboardFilterForm(forms.Form):
    """Filters for scan and finding tables."""

    asset_id = forms.IntegerField(
        label=gettext_lazy("Asset ID"),
        min_value=1,
        required=False,
    )
    affected_status = forms.ChoiceField(
        label=gettext_lazy("Affected status"),
        choices=(
            ("", gettext_lazy("All statuses")),
            *AFFECTED_STATUS_CHOICES,
        ),
        required=False,
    )
    assets_page = forms.IntegerField(min_value=1, initial=1, required=False)
    scans_page = forms.IntegerField(min_value=1, initial=1, required=False)
    findings_page = forms.IntegerField(min_value=1, initial=1, required=False)


_SEVERITY_ROWS = (
    ("critical", gettext_noop("Critical")),
    ("high", gettext_noop("High")),
    ("medium", gettext_noop("Medium")),
    ("low", gettext_noop("Low")),
    ("unknown", gettext_noop("Unclassified")),
)
_SOURCE_STATUS_LABELS: dict[str, str] = {
    IntelligenceSource.Status.CURRENT: gettext_noop("Up to date"),
    IntelligenceSource.Status.STALE: gettext_noop("Outdated"),
    IntelligenceSource.Status.UNAVAILABLE: gettext_noop("Unavailable"),
    IntelligenceSource.Status.UNKNOWN: gettext_noop("Unknown"),
}
_SCAN_STATUS_LABELS = {
    ScanRun.Status.QUEUED: "En cola",
    ScanRun.Status.RUNNING: "En curso",
    ScanRun.Status.SUCCEEDED: "Correcto",
    ScanRun.Status.PARTIAL: "Parcial",
    ScanRun.Status.FAILED: "Fallido",
    ScanRun.Status.CANCELLED: "Cancelado",
}
_AFFECTED_STATUS_LABELS = {
    Finding.AffectedStatus.CONFIRMED: "Confirmada",
    Finding.AffectedStatus.POTENTIAL: "Potencial",
    Finding.AffectedStatus.NOT_AFFECTED: "No afectada",
    Finding.AffectedStatus.NOT_APPLICABLE: "No aplicable",
    Finding.AffectedStatus.PENDING_VERIFICATION: "Pendiente de verificar",
}
_INSIGHT_LIMIT = 5


def _running_syncs() -> list[dict[str, Any]]:
    """Combine visible run records with independently observable worker activity."""
    running = {
        run.provider: {
            "label": display_label(PROVIDER_LABELS, run.provider),
            "started_at": run.started_at,
        }
        for run in SyncRun.objects.filter(status=SyncRun.Status.RUNNING)
    }
    for request in ManualSyncRequest.objects.filter(status=ManualSyncRequest.Status.RUNNING):
        running.setdefault(
            request.provider,
            {
                "label": display_label(PROVIDER_LABELS, request.provider),
                "started_at": request.updated_at,
            },
        )
    if connection.vendor == "postgresql":
        prefix = "ciclosec:intelligence:"
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT application_name, xact_start FROM pg_stat_activity "
                "WHERE datname = current_database() AND usename = current_user "
                "AND application_name LIKE %s AND xact_start IS NOT NULL",
                [prefix + "%"],
            )
            for name, started_at in cursor.fetchall():
                provider = name[len(prefix) :]
                if provider in PROVIDER_LABELS:
                    running.setdefault(
                        provider,
                        {
                            "label": display_label(PROVIDER_LABELS, provider),
                            "started_at": started_at,
                        },
                    )
    return sorted(running.values(), key=lambda item: item["started_at"], reverse=True)


def _dashboard_insights(
    *,
    actor_id: int | None,
    asset_id: int | None,
    affected_status: str | None,
    sources: list[dict[str, Any]],
) -> dict[str, Any]:
    urgent = (
        latest_finding_observations(visible_findings(
            actor_id, queryset=Finding.objects.select_related("asset", "risk_assessment")
        ))
        .filter(
            risk_assessment__level__in=[RiskAssessment.Level.HIGH, RiskAssessment.Level.CRITICAL]
        )
        .filter(
            Q(decision__isnull=True)
            | Q(decision__status__in=[FindingDecision.Status.OPEN, FindingDecision.Status.ASSIGNED])
        )
    )
    if asset_id is not None:
        urgent = urgent.filter(asset_id=asset_id)
    if affected_status:
        urgent = urgent.filter(affected_status=affected_status)

    related_findings = visible_findings(
        actor_id,
        queryset=Finding.objects.filter(
            Q(vulnerability_id=OuterRef("root_id"))
            | Q(vulnerability__merged_into_id=OuterRef("root_id"))
        ),
    ).order_by("-created_at", "-id")
    advisories = AdvisoryRecord.objects.filter(
        Q(vulnerability_id=OuterRef("root_id"))
        | Q(vulnerability__merged_into_id=OuterRef("root_id")),
        is_active=True,
    ).order_by("-retrieved_at", "-id")
    cves = (
        VulnerabilityAlias.objects.filter(namespace=VulnerabilityAlias.Namespace.CVE)
        .select_related("vulnerability")
        .annotate(
            root_id=Coalesce("vulnerability__merged_into_id", "vulnerability_id"),
            published=Coalesce(
                "vulnerability__published_at", "vulnerability__merged_into__published_at"
            ),
            has_finding=Exists(related_findings),
            related_finding_id=Subquery(related_findings.values("id")[:1]),
            provider=Subquery(advisories.values("provider")[:1]),
        )
        .filter(published__isnull=False)
        .order_by("-published", "-id")
    )
    freshness = {source["provider"]: source for source in sources}

    def cve_rows(related_only: bool) -> list[dict[str, Any]]:
        rows = []
        selected = cves.filter(has_finding=True) if related_only else cves
        for alias in selected[:_INSIGHT_LIMIT]:
            source = freshness.get(alias.provider)
            rows.append(
                {
                    "identifier": alias.identifier,
                    "finding_id": alias.related_finding_id,
                    "published_at": alias.published,
                    "provider_label": (
                        display_label(PROVIDER_LABELS, alias.provider) if alias.provider else None
                    ),
                    "source_status": (
                        gettext("Unknown")
                        if not source
                        else display_label(_SOURCE_STATUS_LABELS, source["status"])
                    ),
                    "last_success_at": source["last_success_at"] if source else None,
                }
            )
        return rows

    return {
        "urgent_findings": urgent.order_by(
            F("risk_assessment__score").desc(nulls_last=True), "-id"
        )[:_INSIGHT_LIMIT],
        "recent_related_cves": cve_rows(True),
        "recent_local_cves": cve_rows(False),
    }


def _page_navigation(
    request: HttpRequest,
    *,
    page_key: str,
    page: int,
    page_size: int,
    total: int,
) -> dict[str, int | str | None]:
    """Create bounded page links while preserving valid filters and other pages."""
    query = QueryDict("", mutable=True)
    for key in ("asset_id", "affected_status", "assets_page", "scans_page", "findings_page"):
        value = request.GET.get(key)
        if value:
            query[key] = value

    total_pages = max(1, (total + page_size - 1) // page_size)

    def page_url(target: int) -> str:
        page_query = query.copy()
        page_query[page_key] = str(target)
        return f"?{page_query.urlencode()}"

    return {
        "page": page,
        "total_pages": total_pages,
        "previous_url": page_url(page - 1) if page > 1 else None,
        "next_url": page_url(page + 1) if page * page_size < total else None,
    }


def _finding_severity_rows(
    *,
    actor_id: int | None,
    asset_id: int | None,
    affected_status: str | None,
) -> list[dict[str, int | str]]:
    """Count vulnerability severities for the active dashboard filters."""
    findings = latest_finding_observations(visible_findings(
        actor_id, queryset=Finding.objects.filter(kind=Finding.Kind.VULNERABILITY)
    ))
    if asset_id is not None:
        findings = findings.filter(asset_id=asset_id)
    if affected_status is not None:
        findings = findings.filter(affected_status=affected_status)

    counts = {key: 0 for key, _label in _SEVERITY_ROWS}
    for row in findings.values("severity").annotate(total=Count("pk")):
        severity = (row["severity"] or "").casefold()
        key = severity if severity in counts and severity != "unknown" else "unknown"
        counts[key] += row["total"]

    maximum = max(counts.values(), default=0)
    total = sum(counts.values())
    cumulative = 0
    rows: list[dict[str, int | str]] = []
    for key, label in _SEVERITY_ROWS:
        rows.append(
            {
                "key": key,
                "label": gettext(label),
                "count": counts[key],
                "percentage": round(counts[key] * 100 / maximum) if maximum else 0,
                "share": f"{counts[key] * 100 / total:.4f}" if total else "0",
                "offset": f"{cumulative * 100 / total:.4f}" if total else "0",
            }
        )
        cumulative += counts[key]
    return rows


@never_cache
@login_required
@transaction.atomic
def dashboard(request: HttpRequest) -> HttpResponse:
    """Render a read-only overview and reject malformed filters visibly."""
    filter_form = DashboardFilterForm(request.GET)
    if not filter_form.is_valid():
        return render(
            request,
            "web/dashboard.html",
            {"filter_form": filter_form, "active_nav": "dashboard"},
            status=400,
        )

    summary = get_dashboard_summary(
        actor_id=request.user.pk,
        asset_id=filter_form.cleaned_data["asset_id"],
        affected_status=filter_form.cleaned_data["affected_status"] or None,
        assets_page=filter_form.cleaned_data["assets_page"] or 1,
        scans_page=filter_form.cleaned_data["scans_page"] or 1,
        findings_page=filter_form.cleaned_data["findings_page"] or 1,
    )
    coverage = summary["coverage"]
    coverage_counts = coverage["counts"]
    enabled_total = coverage["enabled_total"]
    execution = get_effective_config().scanning.execution
    active_scans = visible_scans(
        request.user.pk, queryset=ScanRun.objects.filter(status=ScanRun.Status.RUNNING)
    )
    active_syncs = _running_syncs()
    severity_rows = _finding_severity_rows(
        actor_id=request.user.pk,
        asset_id=filter_form.cleaned_data["asset_id"],
        affected_status=filter_form.cleaned_data["affected_status"] or None,
    )
    context = {
        "active_nav": "dashboard",
        "filter_form": filter_form,
        "summary": summary,
        "active_scans": active_scans.select_related("asset").order_by("-created_at", "-pk")[:5],
        "active_scan_count": active_scans.count(),
        "active_syncs": active_syncs[:5],
        "active_sync_count": len(active_syncs),
        **_dashboard_insights(
            actor_id=request.user.pk,
            asset_id=filter_form.cleaned_data["asset_id"],
            affected_status=filter_form.cleaned_data["affected_status"] or None,
            sources=summary["sources"],
        ),
        "manual_scans_enabled": execution.allow_on_demand,
        "repository_scanner_network_authorized": (execution.allow_repository_scanners_with_network),
        "repository_scanner_use_local_databases": (
            execution.repository_scanner_use_local_databases
        ),
        "has_repository_assets": any(
            asset["kind"] == Asset.Kind.REPOSITORY for asset in summary["assets"]["items"]
        ),
        "coverage_percent": (
            round(coverage_counts["current"] * 100 / enabled_total) if enabled_total else 0
        ),
        "severity_rows": severity_rows,
        "severity_total": sum(int(row["count"]) for row in severity_rows),
        "asset_pagination": _page_navigation(
            request,
            page_key="assets_page",
            page=filter_form.cleaned_data["assets_page"] or 1,
            page_size=ASSET_PAGE_SIZE,
            total=summary["assets"]["total"],
        ),
        "scan_pagination": _page_navigation(
            request,
            page_key="scans_page",
            page=filter_form.cleaned_data["scans_page"] or 1,
            page_size=SCAN_PAGE_SIZE,
            total=summary["scans"]["total"],
        ),
        "finding_pagination": _page_navigation(
            request,
            page_key="findings_page",
            page=filter_form.cleaned_data["findings_page"] or 1,
            page_size=FINDING_PAGE_SIZE,
            total=summary["findings"]["total"],
        ),
        "source_rows": [
            {
                **source,
                "label": display_label(PROVIDER_LABELS, source["provider"]),
                "status_label": display_label(_SOURCE_STATUS_LABELS, source["status"]),
            }
            for source in summary["sources"]
        ],
        "scan_rows": [
            {
                **scan,
                "status_label": _SCAN_STATUS_LABELS.get(scan["status"], scan["status"]),
            }
            for scan in summary["scans"]["items"]
        ],
        "finding_rows": [
            {
                **finding,
                "affected_status_label": _AFFECTED_STATUS_LABELS.get(
                    finding["affected_status"],
                    finding["affected_status"],
                ),
            }
            for finding in summary["findings"]["items"]
        ],
        "asset_rows": [
            {
                **asset,
                "kind_label": display_label(ASSET_KIND_LABELS, asset["kind"]),
                "environment_label": display_label(ASSET_ENVIRONMENT_LABELS, asset["environment"]),
                "exposure_label": display_label(ASSET_EXPOSURE_LABELS, asset["exposure"]),
            }
            for asset in summary["assets"]["items"]
        ],
    }
    if request.headers.get("X-CicloSec-Live") == "dashboard":
        return render(request, "web/partials/dashboard_live_content.html", context)
    return render(request, "web/dashboard.html", context)
