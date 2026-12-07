"""Administrative APIs for notification routes and their delivery history."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import (
    PermissionDenied as DjangoPermissionDenied,
)
from django.core.exceptions import (
    ValidationError as DjangoValidationError,
)
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.exceptions import ValidationError as DRFValidationError
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.notifications.delivery import (
    test_route_connection,
)
from ciclosec.notifications.models import (
    NotificationAttempt,
    NotificationDelivery,
    NotificationRoute,
)
from ciclosec.notifications.services import disable_route, save_route


class ActiveSuperuserPermission(BasePermission):
    def has_permission(self, request: Request, view: APIView) -> bool:
        user = request.user
        return bool(user and user.is_authenticated and user.is_active and user.is_superuser)


def _actor_id(request: Request) -> int:
    if request.user.pk is None:
        raise PermissionDenied("An active account is required.")
    return request.user.pk


class StrictBooleanField(serializers.BooleanField):
    def to_internal_value(self, data: object) -> bool:
        if type(data) is not bool:
            self.fail("invalid")
        return bool(data)


class NotificationRouteInput(serializers.Serializer[dict[str, Any]]):
    confirm = StrictBooleanField(write_only=True)
    project_id = serializers.IntegerField(min_value=1, allow_null=True)
    name = serializers.CharField(max_length=128)
    channel = serializers.ChoiceField(choices=NotificationRoute.Channel.choices)
    email_address = serializers.CharField(max_length=254, required=False, allow_blank=True)
    webhook_url_env = serializers.CharField(max_length=128, required=False, allow_blank=True)
    webhook_url_secret_provider = serializers.CharField(
        max_length=32, required=False, allow_blank=True
    )
    webhook_url_secret_name = serializers.CharField(
        max_length=256, required=False, allow_blank=True
    )
    signing_secret_env = serializers.CharField(max_length=128, required=False, allow_blank=True)
    signing_secret_provider = serializers.CharField(
        max_length=32, required=False, allow_blank=True
    )
    signing_secret_name = serializers.CharField(
        max_length=256, required=False, allow_blank=True
    )
    event_types = serializers.ListField(
        child=serializers.ChoiceField(choices=NotificationRoute.EventType.choices),
        allow_empty=False,
        max_length=len(NotificationRoute.EventType.choices),
    )
    minimum_severity = serializers.ChoiceField(
        choices=NotificationRoute.Severity.choices,
        required=False,
        default=NotificationRoute.Severity.ALL,
    )
    summary_interval = serializers.ChoiceField(
        choices=NotificationRoute.SummaryInterval.choices,
        required=False,
        default=NotificationRoute.SummaryInterval.NONE,
    )
    enabled = StrictBooleanField(required=False, default=False)


class ConfirmInput(serializers.Serializer[dict[str, Any]]):
    confirm = StrictBooleanField()


def _route_json(route: NotificationRoute) -> dict[str, object]:
    return {
        "id": route.pk,
        "project_id": route.project_id,
        "name": route.name,
        "channel": route.channel,
        "email_address": route.email_address,
        "webhook_url_env": route.webhook_url_env,
        "webhook_url_secret_provider": route.webhook_url_secret_provider,
        "webhook_url_secret_name": route.webhook_url_secret_name,
        "signing_secret_env": route.signing_secret_env,
        "signing_secret_provider": route.signing_secret_provider,
        "signing_secret_name": route.signing_secret_name,
        "event_types": route.event_types,
        "minimum_severity": route.minimum_severity,
        "summary_interval": route.summary_interval,
        "enabled": route.enabled,
        "created_by_id": route.created_by_id,
        "updated_by_id": route.updated_by_id,
        "last_summary_at": route.last_summary_at,
        "next_summary_at": route.next_summary_at,
        "created_at": route.created_at,
        "updated_at": route.updated_at,
    }


class NotificationRoutesAPIView(APIView):
    permission_classes = [IsAuthenticated, ActiveSuperuserPermission]

    def get(self, request: Request) -> Response:
        routes = NotificationRoute.objects.order_by("project_id", "name", "pk")
        return Response({"items": [_route_json(route) for route in routes]})

    def post(self, request: Request) -> Response:
        values = _validated(request, NotificationRouteInput)
        if values.pop("confirm") is not True:
            raise PermissionDenied("Explicit confirmation is required.")
        try:
            route = save_route(actor_id=_actor_id(request), values=values)
        except DjangoPermissionDenied:
            raise PermissionDenied("Notification administration is not authorized.") from None
        except DjangoValidationError as error:
            raise DRFValidationError(
                error.message_dict if hasattr(error, "message_dict") else error.messages
            ) from None
        return Response(_route_json(route), status=201)


class NotificationRouteAPIView(APIView):
    permission_classes = [IsAuthenticated, ActiveSuperuserPermission]

    def get(self, request: Request, pk: int) -> Response:
        route = get_object_or_404(NotificationRoute, pk=pk)
        return Response(_route_json(route))

    def put(self, request: Request, pk: int) -> Response:
        values = _validated(request, NotificationRouteInput)
        if values.pop("confirm") is not True:
            raise PermissionDenied("Explicit confirmation is required.")
        try:
            route = save_route(actor_id=_actor_id(request), route_id=pk, values=values)
        except DjangoPermissionDenied:
            raise PermissionDenied("Notification administration is not authorized.") from None
        except DjangoValidationError as error:
            raise DRFValidationError(
                error.message_dict if hasattr(error, "message_dict") else error.messages
            ) from None
        return Response(_route_json(route))

    def delete(self, request: Request, pk: int) -> Response:
        values = _validated(request, ConfirmInput)
        if values["confirm"] is not True:
            raise PermissionDenied("Explicit confirmation is required.")
        get_object_or_404(NotificationRoute, pk=pk)
        try:
            route = disable_route(actor_id=_actor_id(request), route_id=pk)
        except DjangoPermissionDenied:
            raise PermissionDenied("Notification administration is not authorized.") from None
        return Response(_route_json(route))


class NotificationRoutePreviewAPIView(APIView):
    permission_classes = [IsAuthenticated, ActiveSuperuserPermission]

    def get(self, request: Request, pk: int) -> Response:
        route = get_object_or_404(NotificationRoute, pk=pk)
        event_type = route.event_types[0]
        sample_data: dict[str, object] = {
            "finding_id": 12,
            "asset_id": 34,
            "scan_run_id": 56,
            "vulnerability_id": "CVE-2025-0001",
        }
        if event_type == NotificationRoute.EventType.IMPORT_SUCCEEDED:
            sample_data = {
                "import_id": 12,
                "asset_id": 34,
                "project_version_id": 56,
                "format": "cyclonedx",
            }
        elif event_type == NotificationRoute.EventType.POLICY_VIOLATION:
            sample_data = {
                "evaluation_id": 12,
                "asset_id": 34,
                "scan_run_id": 56,
                "outcome": "fail",
            }
        elif event_type == NotificationRoute.EventType.PROVIDER_FAILURE:
            sample_data = {"provider": "nvd", "sync_run_id": 56}
        elif event_type == NotificationRoute.EventType.SOURCE_STALE:
            sample_data = {
                "provider": "nvd",
                "last_success_at": "2026-01-01T00:00:00+00:00",
                "stale_after_seconds": 86400,
            }
        elif event_type == NotificationRoute.EventType.OUTBOX_BACKLOG:
            sample_data = {"pending_count": 8000, "dead_count": 0, "threshold": 8000}
        return Response(
            {
                "route_id": route.pk,
                "channel": route.channel,
                "project_id": route.project_id,
                "event_types": route.event_types,
                "fields_shared": [
                    "event_id",
                    "event_type",
                    "project_id",
                    "created_at",
                    "severity",
                    "data",
                ],
                "sample": {
                    "event_id": 0,
                    "event_type": event_type,
                    "project_id": route.project_id,
                    "created_at": timezone.now().isoformat(),
                    "severity": "high",
                    "data": sample_data,
                },
                "included_data": "Only allowlisted identifiers and severity; no source paths, "
                "raw tool output, package secrets, credentials, or findings evidence.",
            }
        )


class NotificationRouteTestAPIView(APIView):
    permission_classes = [IsAuthenticated, ActiveSuperuserPermission]

    def post(self, request: Request, pk: int) -> Response:
        values = _validated(request, ConfirmInput)
        if values["confirm"] is not True:
            raise PermissionDenied("Explicit confirmation is required.")
        get_object_or_404(NotificationRoute, pk=pk)
        try:
            result = test_route_connection(actor_id=_actor_id(request), route_id=pk)
        except DjangoPermissionDenied:
            raise PermissionDenied("Notification administration is not authorized.") from None
        body = {
            "id": result.pk,
            "status": result.status,
            "error_code": result.error_code,
            "created_at": result.created_at,
        }
        status = 200 if result.status == result.Status.SUCCEEDED else 502
        return Response(body, status=status)


class NotificationDeliveriesAPIView(APIView):
    permission_classes = [IsAuthenticated, ActiveSuperuserPermission]

    def get(self, request: Request) -> Response:
        status_filter = request.query_params.get("status", "")
        if status_filter and status_filter not in NotificationDelivery.Status.values:
            return Response({"detail": "Unsupported delivery status."}, status=400)
        try:
            limit = int(request.query_params.get("limit", "50"))
        except ValueError:
            return Response({"detail": "Limit must be an integer."}, status=400)
        if not 1 <= limit <= 100:
            return Response({"detail": "Limit must be from 1 to 100."}, status=400)
        deliveries = NotificationDelivery.objects.select_related("event", "route")
        if status_filter:
            deliveries = deliveries.filter(status=status_filter)
        rows: list[dict[str, object]] = []
        for delivery in deliveries.order_by("-created_at", "-pk")[:limit]:
            attempts = list(
                NotificationAttempt.objects.filter(delivery=delivery)
                .order_by("number")
                .values("number", "outcome", "error_code", "attempted_at")
            )
            rows.append(
                {
                    "id": delivery.pk,
                    "event_id": delivery.event_id,
                    "event_type": delivery.event.event_type,
                    "project_id": delivery.event.project_id,
                    "route_id": delivery.route_id,
                    "route_name": delivery.route.name,
                    "status": delivery.status,
                    "attempt_count": delivery.attempt_count,
                    "last_error_code": delivery.last_error_code,
                    "next_attempt_at": delivery.next_attempt_at,
                    "delivered_at": delivery.delivered_at,
                    "created_at": delivery.created_at,
                    "attempts": attempts,
                }
            )
        return Response({"items": rows})


def _validated(
    request: Request,
    serializer_class: type[serializers.Serializer[Any]],
) -> dict[str, Any]:
    serializer = serializer_class(data=request.data)
    serializer.is_valid(raise_exception=True)
    return dict(serializer.validated_data)
