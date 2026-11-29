"""Authenticated REST viewsets for registered assets."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal, TypeVar

from django.contrib.admin.models import DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Model
from django.db.models.deletion import ProtectedError
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.serializers import BaseSerializer
from rest_framework.viewsets import ModelViewSet

from ciclosec.assets.api.serializers import (
    AssetSerializer,
    ContainerImageSerializer,
    RepositorySerializer,
    SBOMComponentsQuerySerializer,
)
from ciclosec.assets.models import Asset, ContainerImage, Repository
from ciclosec.assets.services import ASSET_DELETION_AUDIT_MESSAGE, record_asset_write
from ciclosec.common.api_pagination import LimitOffsetListMixin
from ciclosec.common.permissions import OperatorOrReadOnlySuperuserDelete, lock_active_operator
from ciclosec.inventory.services import list_asset_components
from ciclosec.scans.models import ScanRun, ScanSchedule
from ciclosec.scans.scheduling import (
    describe_schedule,
    dispatch_scheduled_scan,
    pause_reason,
    source_fingerprint,
    source_snapshot,
)
from ciclosec.scans.services import (
    ActiveScanError,
    RepositoryScannerNetworkNotAuthorized,
    ScanQueueFullError,
    create_scan_for_locked_asset,
    record_schedule_change,
)

_Model = TypeVar("_Model", bound=Model)


@method_decorator(never_cache, name="dispatch")
class ConfirmedDeletionViewSet(ModelViewSet[_Model]):
    """Revalidate writes and require confirmation with audit for deletion."""

    def perform_create(self, serializer: BaseSerializer[_Model]) -> None:
        with transaction.atomic():
            lock_active_operator(self.request.user)
            obj = serializer.save()
            record_asset_write(actor_id=self.request.user.pk, obj=obj, created=True, channel="API")

    def perform_update(self, serializer: BaseSerializer[_Model]) -> None:
        with transaction.atomic():
            lock_active_operator(self.request.user)
            obj = serializer.save()
            record_asset_write(actor_id=self.request.user.pk, obj=obj, created=False, channel="API")

    def destroy(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        if not isinstance(request.data, Mapping) or request.data.get("confirm") is not True:
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        actor_id = request.user.pk
        if actor_id is None:
            raise PermissionDenied("An active superuser is required.")
        try:
            with transaction.atomic():
                authorized = (
                    get_user_model()
                    .objects.select_for_update()
                    .filter(pk=actor_id, is_active=True, is_superuser=True)
                    .exists()
                )
                if not authorized:
                    raise PermissionDenied("An active superuser is required.")
                obj = self.get_object()
                object_id = str(obj.pk)
                object_label = obj._meta.label
                content_type = ContentType.objects.get_for_model(obj)
                self.perform_destroy(obj)
                LogEntry.objects.create(
                    user_id=actor_id,
                    content_type=content_type,
                    object_id=object_id,
                    object_repr=f"{object_label} #{object_id}",
                    action_flag=DELETION,
                    change_message=ASSET_DELETION_AUDIT_MESSAGE,
                )
        except ProtectedError:
            return Response(
                {"detail": "This resource is referenced and cannot be deleted."}, status=409
            )
        return Response(status=status.HTTP_204_NO_CONTENT)


class AssetViewSet(LimitOffsetListMixin, ConfirmedDeletionViewSet[Asset]):
    """List and manage registered assets."""

    queryset = Asset.objects.all()
    serializer_class = AssetSerializer
    permission_classes = [OperatorOrReadOnlySuperuserDelete]

    def filter_queryset(self, queryset: Any) -> Any:
        kind = self.request.query_params.get("kind")
        enabled = self.request.query_params.get("enabled")
        search = self.request.query_params.get("search")
        if kind in Asset.Kind.values:
            queryset = queryset.filter(kind=kind)
        if enabled in {"true", "false"}:
            queryset = queryset.filter(enabled=enabled == "true")
        if search:
            search = search.strip()[:200]
            if search:
                queryset = queryset.filter(name__icontains=search)
        return queryset.order_by("name", "id")

    @action(detail=True, methods=["get", "post"], url_path="scan-schedule")
    @method_decorator(never_cache)
    def scan_schedule(
        self,
        request: Request,
        *args: Any,
        audit_channel: Literal["API", "dashboard"] = "API",
        **kwargs: Any,
    ) -> Response:
        asset = self.get_object()
        if request.method == "GET":
            return Response(describe_schedule(asset))
        if not (request.user.is_staff or request.user.is_superuser):
            raise PermissionDenied("Only administrators can change scan schedules.")
        data = request.data if isinstance(request.data, Mapping) else {}
        enabled = data.get("enabled")
        if not (isinstance(enabled, bool) or enabled in ("true", "false")):
            return Response({"detail": "A boolean enabled value is required."}, status=400)
        enabled = enabled is True or enabled == "true"
        if enabled and data.get("confirm") is not True and data.get("confirm") != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        expected_source = data.get("source_fingerprint")
        if enabled and not isinstance(expected_source, str):
            return Response({"detail": "Review the source before authorizing it."}, status=400)
        dispatch_failed = False
        with transaction.atomic():
            lock_active_operator(request.user)
            asset = Asset.objects.select_for_update().get(pk=asset.pk)
            schedule = ScanSchedule.objects.select_for_update().filter(asset=asset).first()
            if not enabled:
                if schedule is not None and schedule.enabled:
                    schedule.enabled = False
                    schedule.save(update_fields=["enabled"])
                    record_schedule_change(
                        asset=asset,
                        actor_id=request.user.pk,
                        operation="disable",
                        channel=audit_channel,
                    )
                return Response({"status": "disabled"})
            source = source_snapshot(asset)
            if expected_source != source_fingerprint(source):
                return Response(
                    {"detail": "The source changed; review it before authorizing."}, status=409
                )
            if (
                schedule is not None
                and schedule.enabled
                and not pause_reason(schedule)
                and source == schedule.source_snapshot
            ):
                return Response({"detail": "The schedule is already enabled."}, status=409)
            try:
                scan = create_scan_for_locked_asset(asset)
            except ActiveScanError as error:
                return Response({"detail": str(error), "scan_id": error.scan_id}, status=409)
            except RepositoryScannerNetworkNotAuthorized as error:
                return Response(
                    {
                        "detail": str(error),
                        "code": ScanRun.Diagnostic.REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED,
                    },
                    status=403,
                )
            except ScanQueueFullError:
                return Response({"detail": "The scan queue is full."}, status=429)
            activated_at = timezone.now()
            # The first scan must belong to this authorization window.
            scan.metadata = {**scan.metadata, "scheduled_source": source}
            scan.save(update_fields=["metadata"])
            if schedule is None:
                schedule = ScanSchedule(asset=asset)
            schedule.enabled = True
            schedule.activated_at = min(activated_at, scan.created_at)
            schedule.last_scan = scan
            schedule.paused_reason = ""
            schedule.source_snapshot = source
            schedule.save()
            record_schedule_change(
                asset=asset,
                actor_id=request.user.pk,
                operation="enable",
                channel=audit_channel,
            )

            def dispatch() -> None:
                nonlocal dispatch_failed
                dispatch_failed = not dispatch_scheduled_scan(scan)

            transaction.on_commit(dispatch)
        if dispatch_failed:
            return Response(
                {"detail": "Task delivery could not be confirmed.", "scan_id": scan.pk},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response({"status": "enabled", "scan_id": scan.pk}, status=202)

    @action(detail=True, methods=["get"], url_path="sbom")
    def sbom(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Return normalized components from this asset's latest or selected SBOM."""
        asset = self.get_object()
        query = SBOMComponentsQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        scan_run_id = query.validated_data.get("scan_run_id")
        if scan_run_id is not None and not asset.scan_runs.filter(pk=scan_run_id).exists():
            raise ValidationError({"scan_run_id": "The scan run does not belong to this asset."})
        return Response(
            list_asset_components(
                asset_id=asset.pk,
                scan_run_id=scan_run_id,
                limit=query.validated_data["limit"],
                offset=query.validated_data["offset"],
            )
        )


class RepositoryViewSet(LimitOffsetListMixin, ConfirmedDeletionViewSet[Repository]):
    """List and manage configured GitHub repositories."""

    queryset = Repository.objects.select_related("asset").all()
    serializer_class = RepositorySerializer
    permission_classes = [OperatorOrReadOnlySuperuserDelete]

    def filter_queryset(self, queryset: Any) -> Any:
        search = self.request.query_params.get("search")
        if search:
            search = search.strip()[:200]
            if search:
                queryset = queryset.filter(owner__icontains=search) | queryset.filter(
                    repository_name__icontains=search
                )
        return queryset.order_by("owner", "repository_name", "id")


class ContainerImageViewSet(LimitOffsetListMixin, ConfirmedDeletionViewSet[ContainerImage]):
    """List and manage configured container image references."""

    queryset = ContainerImage.objects.select_related("asset").all()
    serializer_class = ContainerImageSerializer
    permission_classes = [OperatorOrReadOnlySuperuserDelete]

    def filter_queryset(self, queryset: Any) -> Any:
        search = self.request.query_params.get("search")
        if search:
            search = search.strip()[:200]
            if search:
                queryset = queryset.filter(image_reference__icontains=search)
        return queryset.order_by("image_reference", "id")
