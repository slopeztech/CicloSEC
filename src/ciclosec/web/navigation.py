"""Counts shown consistently in the authenticated navigation."""

from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from ciclosec.assets.access import visible_assets, visible_findings, visible_scans
from ciclosec.findings.services import latest_finding_observations
from ciclosec.scans.models import ReportHistoryEntry, ScanRun


def _counts(request: HttpRequest) -> dict[str, int]:
    with transaction.atomic():
        reports = ReportHistoryEntry.objects.all()
        if not request.user.is_superuser:
            reports = reports.filter(actor_id=request.user.pk)
        reports = reports.filter(
            asset_id_value__in=visible_assets(request.user.pk).values("pk")
        )
        return {
            "assets": visible_assets(request.user.pk).count(),
            "findings": latest_finding_observations(visible_findings(request.user.pk)).count(),
            "running_scans": visible_scans(
                request.user.pk, queryset=ScanRun.objects.filter(status=ScanRun.Status.RUNNING)
            ).count(),
            "reports": reports.count(),
        }


def navigation_context(request: HttpRequest) -> dict[str, object]:
    if not request.user.is_authenticated or not request.user.is_active:
        return {}
    return {"navigation_counts": _counts(request)}


@never_cache
@login_required
@require_GET
@transaction.atomic
def navigation_counts(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    return JsonResponse(_counts(request))
