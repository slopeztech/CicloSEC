"""Policy evaluation and review screens."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import AbstractUser
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db import transaction
from django.db.models import Prefetch, QuerySet
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache

from ciclosec.assets.access import (
    project_ids_for_actor,
    project_isolation_enabled,
    visible_assets,
    visible_scans,
)
from ciclosec.assets.models import Asset
from ciclosec.findings import policies, services
from ciclosec.findings.models import (
    PolicyViolationReviewEvent,
    SecurityPolicyEvaluation,
    SecurityPolicyViolation,
)
from ciclosec.scans.models import ScanRun
from ciclosec.web.forms import PolicyViolationReviewForm


@never_cache
@login_required
@transaction.atomic
def policy_reviews(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active or request.user.pk is None:
        return HttpResponse(status=403)
    assets = visible_assets(request.user.pk).select_related("project").order_by("name", "pk")
    reviewable_asset_ids = _reviewable_asset_ids(request.user, assets)
    scans = visible_scans(
        request.user.pk,
        queryset=ScanRun.objects.filter(
            status__in=[ScanRun.Status.SUCCEEDED, ScanRun.Status.PARTIAL]
        ),
    ).select_related("asset").order_by("-created_at", "-pk")
    if request.method == "POST":
        raw_violation_id = request.POST.get("violation_id", "")
        if raw_violation_id:
            if not raw_violation_id.isdecimal():
                return HttpResponse("Selecciona una violación disponible.", status=400)
            violation = get_object_or_404(
                SecurityPolicyViolation.objects.select_related("evaluation__asset"),
                pk=int(raw_violation_id),
                evaluation__asset_id__in=assets.values("pk"),
            )
            form = PolicyViolationReviewForm(request.POST)
            if not form.is_valid():
                messages.error(request, "Revisa los datos de la decisión.")
                evaluations = _policy_evaluations(assets)
                return render(
                    request,
                    "web/policies.html",
                    {
                        "active_nav": "policies",
                        "scans": scans[:100],
                        "evaluations": evaluations,
                        "violations": _policy_violations(assets),
                        "review_form": form,
                        "reviewable_asset_ids": reviewable_asset_ids,
                        "invalid_violation_id": violation.pk,
                    },
                    status=400,
                )
            try:
                services.review_policy_violation(
                    violation_id=violation.pk,
                    status=form.cleaned_data["status"],
                    reason=form.cleaned_data["reason"],
                    actor=request.user,
                    assignee=form.cleaned_data["assignee"],
                    justification_type=form.cleaned_data["justification_type"],
                    comment=form.cleaned_data["comment"],
                    expires_at=form.cleaned_data["expires_at"],
                )
            except services.FindingDecisionError as error:
                messages.error(request, str(error))
                return redirect("policy-reviews")
            except (PermissionError, DjangoPermissionDenied):
                return HttpResponse("No tienes permiso para revisar esta violación.", status=403)
            messages.success(request, "Decisión de política registrada.")
            return redirect("policy-reviews")
        raw_scan_id = request.POST.get("scan_run_id", "")
        if not raw_scan_id.isdecimal():
            return HttpResponse("Selecciona un escaneo disponible.", status=400)
        scan = get_object_or_404(scans, pk=int(raw_scan_id))
        try:
            result = policies.evaluate_scan_policies(
                asset_id=scan.asset_id,
                scan_run_id=scan.pk,
                actor_id=request.user.pk,
                permission="operate",
            )
        except (PermissionError, DjangoPermissionDenied):
            return HttpResponse("No tienes permiso para evaluar este proyecto.", status=403)
        messages.success(
            request,
            f"Evaluación terminada: {result['outcome']} ({result['policy_count']} políticas).",
        )
        return redirect("policy-reviews")

    evaluations = _policy_evaluations(assets)
    return render(
        request,
        "web/policies.html",
        {
            "active_nav": "policies",
            "scans": scans[:100],
            "evaluations": evaluations,
            "violations": _policy_violations(assets),
            "review_form": PolicyViolationReviewForm(),
            "reviewable_asset_ids": reviewable_asset_ids,
        },
    )


def _policy_evaluations(
    assets: QuerySet[Asset],
) -> QuerySet[SecurityPolicyEvaluation]:
    return (
        SecurityPolicyEvaluation.objects.filter(asset_id__in=assets.values("pk"))
        .select_related("asset", "policy_version__policy", "scan_run")
        .prefetch_related("violations")
        .order_by("-created_at", "-pk")[:100]
    )


def _policy_violations(
    assets: QuerySet[Asset],
) -> QuerySet[SecurityPolicyViolation]:
    return (
        SecurityPolicyViolation.objects.filter(
            evaluation__asset_id__in=assets.values("pk")
        )
        .select_related(
            "evaluation__asset",
            "evaluation__policy_version__policy",
            "review__assignee",
            "review__decided_by",
        )
        .prefetch_related(
            Prefetch(
                "review_events",
                queryset=PolicyViolationReviewEvent.objects.select_related(
                    "actor", "assignee"
                ).order_by("-created_at", "-pk")[:10],
                to_attr="recent_review_events",
            )
        )
        .order_by("-evaluation__created_at", "rule_id", "-pk")[:100]
    )


def _reviewable_asset_ids(
    user: AbstractUser, assets: QuerySet[Asset]
) -> set[int]:
    if not project_isolation_enabled():
        if not (user.is_staff or user.is_superuser):
            return set()
        return set(assets.values_list("pk", flat=True))
    project_ids = project_ids_for_actor(user.pk, permission="operate")
    if project_ids is None:
        return set(assets.values_list("pk", flat=True))
    return set(
        assets.filter(project_id__in=project_ids).values_list("pk", flat=True)
    )
