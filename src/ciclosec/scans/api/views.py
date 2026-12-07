"""Authenticated API for requesting and viewing repository scans."""

import logging
from collections.abc import Mapping
from typing import Any, Literal

from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.mixins import CreateModelMixin, ListModelMixin, RetrieveModelMixin
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.viewsets import GenericViewSet

from ciclosec.assets.access import visible_scans
from ciclosec.assets.models import Asset
from ciclosec.common.api_pagination import LimitOffsetListMixin
from ciclosec.common.permissions import ProjectOperatorOrReadOnly, lock_project_operator
from ciclosec.common.settings_service import effective_config
from ciclosec.scanners.tasks import (
    scan_container_image_task,
    scan_ip_target_task,
    scan_repository_task,
    scan_web_target_task,
)
from ciclosec.scans.api.serializers import ScanRunSerializer
from ciclosec.scans.models import ScanRun
from ciclosec.scans.services import (
    ActiveScanError,
    RepositoryScannerNetworkNotAuthorized,
    ScanAssetInvalid,
    ScanCancellationConflict,
    ScanQueueFullError,
    cancel_scan,
    dispatch_scan,
    get_scan_queue_status,
    reserve_manual_scan_for_locked_asset,
    scan_source_executions,
)

logger = logging.getLogger(__name__)


@method_decorator(never_cache, name="dispatch")
class ScanRunViewSet(
    LimitOffsetListMixin,
    CreateModelMixin,
    ListModelMixin,
    RetrieveModelMixin,
    GenericViewSet[ScanRun],
):
    """Request a scan when explicitly enabled and read its recorded result."""

    queryset = ScanRun.objects.select_related("asset").all()
    serializer_class = ScanRunSerializer
    permission_classes = [ProjectOperatorOrReadOnly]
    http_method_names = ["get", "post", "head", "options"]

    def filter_queryset(self, queryset: Any) -> Any:
        asset_id = self.request.query_params.get("asset")
        scan_status = self.request.query_params.get("status")
        if asset_id:
            try:
                queryset = queryset.filter(asset_id=int(asset_id))
            except (TypeError, ValueError):
                return queryset.none()
        if scan_status in ScanRun.Status.values:
            queryset = queryset.filter(status=scan_status)
        return queryset.order_by("-created_at", "-id")

    def get_queryset(self) -> Any:
        queryset = super().get_queryset()
        if not self.request.user.is_authenticated or self.request.user.pk is None:
            return queryset.none()
        return visible_scans(self.request.user.pk, queryset=queryset)

    @action(detail=False, methods=["get"], url_path="queue-status")
    @method_decorator(never_cache)
    def queue_status(self, request: Request) -> Response:
        return Response(get_scan_queue_status(actor_id=request.user.pk))

    def create(
        self,
        request: Request,
        *args: Any,
        audit_channel: Literal["API", "dashboard"] = "API",
        **kwargs: Any,
    ) -> Response:
        if not effective_config(settings.CICLOSEC_CONFIG).scanning.execution.allow_on_demand:
            raise PermissionDenied("On-demand scans are disabled by local configuration.")
        serializer = ScanRunSerializer(data=request.data, context=self.get_serializer_context())
        serializer.is_valid(raise_exception=True)
        dispatch_failed = False
        with transaction.atomic():
            asset_id = serializer.validated_data["asset"].pk
            lock_project_operator(request.user, asset_id)
            asset = get_object_or_404(Asset.objects.select_for_update(), pk=asset_id)
            try:
                scan_run = reserve_manual_scan_for_locked_asset(
                    asset, actor_id=request.user.pk, channel=audit_channel
                )
            except ScanAssetInvalid as error:
                raise ValidationError(str(error)) from None
            except ActiveScanError as error:
                return Response(
                    {
                        "detail": "An active scan already exists for this asset.",
                        "scan_id": error.scan_id,
                    },
                    status=status.HTTP_409_CONFLICT,
                )
            except RepositoryScannerNetworkNotAuthorized as error:
                return Response(
                    {
                        "detail": str(error),
                        "code": ScanRun.Diagnostic.REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED,
                    },
                    status=status.HTTP_403_FORBIDDEN,
                )
            except ScanQueueFullError:
                return Response(
                    {
                        "detail": (
                            "The scan queue is full; try again after a queued scan is processed."
                        )
                    },
                    status=status.HTTP_429_TOO_MANY_REQUESTS,
                )

            serializer.instance = scan_run
            def dispatch() -> None:
                nonlocal dispatch_failed
                senders: dict[str, Any] = {
                    Asset.Kind.CONTAINER_IMAGE: scan_container_image_task.delay,
                    Asset.Kind.REPOSITORY: scan_repository_task.delay,
                    Asset.Kind.DOMAIN: scan_web_target_task.delay,
                    Asset.Kind.WEB_SERVICE: scan_web_target_task.delay,
                    Asset.Kind.IP_ADDRESS: scan_ip_target_task.delay,
                }
                send = senders[asset.kind]
                dispatch_failed = not dispatch_scan(scan_run.pk, send)

            transaction.on_commit(dispatch)
        if dispatch_failed:
            return Response(
                {
                    "detail": (
                        "Task delivery could not be confirmed; inspect the scan before acting."
                    ),
                    "scan_id": scan_run.pk,
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        scan_run.refresh_from_db()
        headers = self.get_success_headers(serializer.data)
        return Response(serializer.data, status=status.HTTP_202_ACCEPTED, headers=headers)

    @action(detail=True, methods=["post"], url_path="cancel-queued")
    def cancel_queued(
        self,
        request: Request,
        pk: str | None = None,
        audit_channel: Literal["API", "dashboard"] = "API",
    ) -> Response:
        confirmation = request.data.get("confirm") if isinstance(request.data, Mapping) else None
        if confirmation is not True and confirmation != "true":
            return Response(
                {"detail": "Explicit confirmation is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return self._cancel_scan(request, pk, audit_channel, "cancel")

    @action(detail=True, methods=["post"], url_path="cancel-ip")
    def cancel_ip(
        self, request: Request, pk: str | None = None,
        audit_channel: Literal["API", "dashboard"] = "API",
    ) -> Response:
        return self._cancel_scan(request, pk, audit_channel, "cancel_ip")

    @action(detail=True, methods=["post"], url_path="cancel-web")
    def cancel_web(
        self, request: Request, pk: str | None = None,
        audit_channel: Literal["API", "dashboard"] = "API",
    ) -> Response:
        return self._cancel_scan(request, pk, audit_channel, "cancel_web")

    def _cancel_scan(
        self, request: Request, pk: str | None, audit_channel: Literal["API", "dashboard"],
        operation: Literal["cancel", "cancel_ip", "cancel_web"],
    ) -> Response:
        confirmation = request.data.get("confirm") if isinstance(request.data, Mapping) else None
        if confirmation is not True and confirmation != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        try:
            scan_id = int(pk or "")
        except ValueError:
            return Response({"detail": "Scan not found."}, status=404)
        try:
            scan, status_code = cancel_scan(
                scan_id=scan_id, actor=request.user, operation=operation,
                channel=audit_channel, confirm=True,
            )
        except ScanRun.DoesNotExist:
            return Response({"detail": "Scan not found."}, status=404)
        except ScanCancellationConflict as error:
            return Response({"detail": str(error)}, status=409)
        return Response({"id": scan.pk, "status": scan.status}, status=status_code)

    @action(detail=True, methods=["get"], url_path="ports")
    def ports(self, request: Request, pk: str | None = None) -> Response:
        scan = self.get_object()
        try:
            limit = int(request.query_params.get("limit", 50))
            offset = int(request.query_params.get("offset", 0))
        except ValueError:
            return Response({"detail": "Invalid pagination."}, status=400)
        if not 1 <= limit <= 100 or offset < 0:
            return Response({"detail": "Invalid pagination."}, status=400)
        observations = scan.ports.order_by("port")
        return Response({
            "total": observations.count(), "limit": limit, "offset": offset,
            "items": list(observations.values(
                "port", "state", "service", "product", "version", "detection",
            )[offset:offset + limit]),
        })

    @action(detail=True, methods=["get"])
    def coverage(self, request: Request, pk: str | None = None) -> Response:
        scan = self.get_object()
        try:
            sources = scan_source_executions(scan)
        except ValueError:
            logger.error("Scanner coverage metadata is invalid for scan %s.", scan.pk)
            return Response({"detail": "Scanner coverage metadata is invalid."}, status=500)
        return Response({"scan_id": scan.pk, "sources": sources})
