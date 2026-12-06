"""Authenticated manual intelligence synchronization API."""

from collections.abc import Mapping

from django.db import DatabaseError
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import serializers, status
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.common.permissions import ActiveAuthenticated, ActiveOperator
from ciclosec.intelligence.manual_sync_service import (
    ManualSyncConfirmationRequired,
    ManualSyncProviderInvalid,
    ManualSyncUnavailable,
    get_manual_sync_status,
    request_manual_sync,
)
from ciclosec.intelligence.models import AdvisoryRecord, ManualSyncAuditEntry
from ciclosec.intelligence.services import get_provider_details


@method_decorator(never_cache, name="dispatch")
class ManualSyncView(APIView):
    permission_classes = [ActiveOperator]
    parser_classes = [JSONParser]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request: Request) -> Response:
        try:
            return Response(get_manual_sync_status(actor=request.user))
        except DatabaseError:
            return Response(
                {"detail": "Synchronization status is unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

    @extend_schema(
        request=inline_serializer(
            name="ManualSyncRequest",
            fields={
                "confirm": serializers.BooleanField(),
                "provider": serializers.CharField(required=False, allow_null=True),
            },
        ),
        responses={202: OpenApiTypes.OBJECT, 400: None, 409: OpenApiTypes.OBJECT, 503: None},
    )
    def post(self, request: Request) -> Response:
        confirm = request.data.get("confirm") if isinstance(request.data, Mapping) else None
        provider = request.data.get("provider") if isinstance(request.data, Mapping) else None
        try:
            result = request_manual_sync(
                actor=request.user,
                confirm=confirm,
                channel=ManualSyncAuditEntry.Channel.API,
                provider=provider,
            )
        except ManualSyncConfirmationRequired:
            return Response(
                {"detail": "Explicit confirmation is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        except ManualSyncProviderInvalid:
            return Response(
                {"detail": "Invalid intelligence provider."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        except (DatabaseError, ManualSyncUnavailable):
            return Response(
                {"detail": "Synchronization status is unavailable; inspect before retrying."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        providers = result["providers"]
        code: int
        if any(
            item["status"] == "uncertain"
            or item["error"] in {"followup_delivery_pending", "followup_delivery_uncertain"}
            for item in providers
        ):
            code = status.HTTP_503_SERVICE_UNAVAILABLE
        elif any(item["duplicate"] for item in providers):
            code = status.HTTP_409_CONFLICT
        else:
            code = status.HTTP_202_ACCEPTED
        return Response(result, status=code)


class ProviderQuery(serializers.Serializer[dict[str, object]]):
    limit = serializers.IntegerField(min_value=1, max_value=100, default=50)
    offset = serializers.IntegerField(min_value=0, default=0)


class ProviderRun(serializers.Serializer[dict[str, object]]):
    id = serializers.IntegerField()
    status = serializers.CharField()
    mode = serializers.CharField()
    started_at = serializers.DateTimeField()
    completed_at = serializers.DateTimeField(allow_null=True)
    records_fetched = serializers.IntegerField()
    records_processed = serializers.IntegerField()
    records_failed = serializers.IntegerField()
    has_error = serializers.BooleanField()


class ProviderDetails(serializers.Serializer[dict[str, object]]):
    provider = serializers.CharField()
    status = serializers.CharField()
    last_attempt_at = serializers.DateTimeField(allow_null=True)
    last_success_at = serializers.DateTimeField(allow_null=True)
    source_updated_at = serializers.DateTimeField(allow_null=True)
    coverage_basis = serializers.CharField()
    coverage_start_at = serializers.DateTimeField(allow_null=True)
    coverage_end_at = serializers.DateTimeField(allow_null=True)
    coverage_complete = serializers.BooleanField(allow_null=True)
    review_required = serializers.BooleanField()
    record_count = serializers.IntegerField()
    active_record_count = serializers.IntegerField()
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = ProviderRun(many=True)


@method_decorator(never_cache, name="dispatch")
class ProviderDetailsView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(parameters=[ProviderQuery], responses={200: ProviderDetails, 404: None})
    def get(self, request: Request, provider: str) -> Response:
        query = ProviderQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        if provider not in AdvisoryRecord.Provider.values:
            return Response({"detail": "Provider not found."}, status=404)
        return Response(get_provider_details(
            provider, limit=query.validated_data["limit"], offset=query.validated_data["offset"]
        ))
