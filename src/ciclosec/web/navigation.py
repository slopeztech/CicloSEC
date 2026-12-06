"""Counts shown consistently in the authenticated navigation."""

from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from ciclosec.assets.models import Asset
from ciclosec.findings.models import Finding
from ciclosec.scans.models import ReportHistoryEntry, ScanRun


def _counts(request: HttpRequest) -> dict[str, int]:
    reports = ReportHistoryEntry.objects.all()
    if not request.user.is_superuser:
        reports = reports.filter(actor_id=request.user.pk)
    return {
        "assets": Asset.objects.count(),
        "findings": Finding.objects.count(),
        "running_scans": ScanRun.objects.filter(status=ScanRun.Status.RUNNING).count(),
        "reports": reports.count(),
    }


def navigation_context(request: HttpRequest) -> dict[str, object]:
    if not request.user.is_authenticated or not request.user.is_active:
        return {}
    return {"navigation_counts": _counts(request)}


@never_cache
@login_required
@require_GET
def navigation_counts(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    return JsonResponse(_counts(request))
