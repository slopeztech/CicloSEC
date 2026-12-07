"""Authenticated finding API."""

from typing import Any

from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import F, Prefetch, Q
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework import serializers, status
from rest_framework.decorators import action
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.viewsets import ReadOnlyModelViewSet

from ciclosec.assets.access import visible_assets
from ciclosec.common.api_pagination import LimitOffsetListMixin
from ciclosec.common.permissions import ProjectOperatorOrReadOnly
from ciclosec.findings.api.serializers import FindingSerializer
from ciclosec.findings.models import Finding, FindingDecision, FindingDecisionEvent
from ciclosec.findings.services import (
    FindingDecisionError,
    recent_decision_events_prefetch,
    review_finding,
)


class FindingDecisionInput(serializers.Serializer[dict[str, Any]]):
    status = serializers.ChoiceField(choices=FindingDecision.Status.choices)
    reason = serializers.CharField(min_length=1, max_length=4000)
    assignee_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    assignee = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    justification_type = serializers.ChoiceField(
        choices=FindingDecision.JustificationType.choices,
        default=FindingDecision.JustificationType.OTHER,
    )
    comment = serializers.CharField(max_length=4000, allow_blank=True, required=False)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        if attrs.get("assignee") is not None and attrs.get("assignee_id") is not None:
            raise serializers.ValidationError(
                "Provide only one of assignee or assignee_id."
            )
        return attrs


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class FindingViewSet(LimitOffsetListMixin, ReadOnlyModelViewSet[Finding]):
    """List and retrieve persisted scan findings."""

    queryset = (
        Finding.objects.select_related(
            "asset",
            "asset__repository",
            "asset__container_image",
            "scan_run",
            "component_occurrence__component",
            "vulnerability",
            "identity",
            "risk_assessment",
            "decision",
            "decision__assignee",
            "decision__decided_by",
        )
        .prefetch_related(
            recent_decision_events_prefetch(),
            Prefetch(
                "identity__decisions",
                queryset=FindingDecision.objects.select_related(
                    "assignee", "decided_by"
                ).order_by("-updated_at", "-pk")[:1],
                to_attr="prefetched_decisions",
            ),
            Prefetch(
                "identity__review_events",
                queryset=FindingDecisionEvent.objects.select_related(
                    "actor", "assignee"
                ).order_by("-created_at", "-id")[:50],
                to_attr="prefetched_review_events",
            ),
        )
        .all()
    )
    serializer_class = FindingSerializer
    permission_classes = [ProjectOperatorOrReadOnly]

    def get_queryset(self) -> Any:
        queryset = super().get_queryset()
        if not self.request.user.is_authenticated or self.request.user.pk is None:
            return queryset.none()
        return queryset.filter(
            asset_id__in=visible_assets(self.request.user.pk).values("pk")
        )

    def filter_queryset(self, queryset: Any) -> Any:
        asset_id = self.request.query_params.get("asset")
        affected_status = self.request.query_params.get("affected_status")
        finding_source = self.request.query_params.get("source")
        scan_id = self.request.query_params.get("scan")
        sort = self.request.query_params.get("sort")
        search = self.request.query_params.get("search")
        if asset_id:
            try:
                queryset = queryset.filter(asset_id=int(asset_id))
            except (TypeError, ValueError):
                return queryset.none()
        if affected_status in Finding.AffectedStatus.values:
            queryset = queryset.filter(affected_status=affected_status)
        if finding_source in Finding.Source.values:
            queryset = queryset.filter(source=finding_source)
        if scan_id:
            try:
                queryset = queryset.filter(scan_run_id=int(scan_id))
            except (TypeError, ValueError):
                return queryset.none()
        if search:
            search = search.strip()[:200]
            if search:
                queryset = queryset.filter(
                    Q(external_id__icontains=search) | Q(package_name__icontains=search)
                    | Q(asset__name__icontains=search)
                )
        if sort == "risk":
            return queryset.order_by(F("risk_assessment__score").desc(nulls_last=True), "-id")
        return queryset.order_by("-created_at", "-id")

    @action(detail=True, methods=["post"], url_path="decision")
    def decision(self, request: Request, pk: int | None = None) -> Response:
        serializer = FindingDecisionInput(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)
        data = serializer.validated_data
        human_status = data["status"]
        reason = data["reason"]
        assignee_id = data.get("assignee_id", data.get("assignee"))
        assignee = None
        if assignee_id not in (None, ""):
            try:
                assignee = get_user_model().objects.get(pk=int(assignee_id), is_active=True)
            except (TypeError, ValueError, get_user_model().DoesNotExist):
                return Response({"detail": "Assignee is not valid."}, status=400)
        try:
            review_finding(
                finding_id=int(self.get_object().pk),
                status=human_status,
                reason=reason,
                actor=request.user,
                assignee=assignee,
                justification_type=data["justification_type"],
                comment=data.get("comment", ""),
                expires_at=data.get("expires_at"),
            )
        except FindingDecisionError as error:
            return Response({"detail": str(error)}, status=400)
        return Response(FindingSerializer(self.get_object()).data, status=status.HTTP_200_OK)
