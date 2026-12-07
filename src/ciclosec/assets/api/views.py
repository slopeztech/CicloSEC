"""Authenticated REST viewsets for registered assets."""

from __future__ import annotations

import builtins
import hashlib
from collections.abc import Mapping
from typing import Any, Literal, TypeVar

from django.contrib.admin.models import DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Model
from django.db.models.deletion import ProtectedError
from django.http import JsonResponse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.serializers import BaseSerializer
from rest_framework.viewsets import ModelViewSet

from ciclosec.assets.access import (
    project_isolation_enabled,
    require_project_permission,
    visible_assets,
)
from ciclosec.assets.api.serializers import (
    AssetSerializer,
    ContainerImageSerializer,
    IPTargetSerializer,
    RepositorySerializer,
    SBOMComponentsQuerySerializer,
    WebTargetSerializer,
)
from ciclosec.assets.ip_targets import set_ip_authorization
from ciclosec.assets.models import (
    Asset,
    ContainerImage,
    IPAuthorizationEvent,
    IPTarget,
    OpenAPIDocument,
    Repository,
    WebTarget,
)
from ciclosec.assets.services import ASSET_DELETION_AUDIT_MESSAGE, record_asset_write
from ciclosec.assets.web_targets import complete_web_verification, create_web_challenge
from ciclosec.common.api_pagination import LimitOffsetListMixin
from ciclosec.common.permissions import (
    ProjectOperatorOrReadOnly,
    lock_active_operator,
    lock_project_operator,
)
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission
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
    IPScanRateLimitError,
    RepositoryScannerNetworkNotAuthorized,
    ScanAssetInvalid,
    ScanQueueFullError,
    create_scan_for_locked_asset,
    record_schedule_change,
)

_Model = TypeVar("_Model", bound=Model)


@method_decorator(never_cache, name="dispatch")
class ConfirmedDeletionViewSet(ModelViewSet[_Model]):
    """Revalidate writes and require confirmation with audit for deletion."""

    def get_queryset(self) -> Any:
        queryset = super().get_queryset()
        if not self.request.user.is_authenticated or self.request.user.pk is None:
            return queryset.none()
        visible = visible_assets(self.request.user.pk)
        if queryset.model is Asset:
            return queryset.filter(pk__in=visible.values("pk"))
        if any(field.name == "asset" for field in queryset.model._meta.fields):
            return queryset.filter(asset_id__in=visible.values("pk"))
        return queryset.none()

    def perform_create(self, serializer: BaseSerializer[_Model]) -> None:
        with transaction.atomic():
            actor_id = self.request.user.pk
            if actor_id is None:
                raise PermissionDenied("An active account is required.")
            asset = serializer.validated_data.get("asset")
            if isinstance(asset, Asset):
                lock_project_operator(self.request.user, asset.pk)
            elif getattr(getattr(serializer.__class__, "Meta", None), "model", None) is Asset:
                try:
                    require_project_permission(
                        actor_id, serializer.validated_data.get("project_id"), "operate"
                    )
                except builtins.PermissionError:
                    raise PermissionDenied({
                        "detail": "Project operator authorization was revoked.",
                        "code": "operator_permission_revoked",
                    }) from None
                if not project_isolation_enabled():
                    lock_active_operator(self.request.user)
            obj = serializer.save()
            record_asset_write(actor_id=actor_id, obj=obj, created=True, channel="API")

    def perform_update(self, serializer: BaseSerializer[_Model]) -> None:
        with transaction.atomic():
            actor_id = self.request.user.pk
            if actor_id is None:
                raise PermissionDenied("An active account is required.")
            current_asset = getattr(serializer.instance, "asset", serializer.instance)
            new_asset = serializer.validated_data.get("asset", current_asset)
            if isinstance(current_asset, Asset):
                lock_project_operator(self.request.user, current_asset.pk)
            if isinstance(new_asset, Asset):
                lock_project_operator(self.request.user, new_asset.pk)
            elif isinstance(serializer.instance, Asset):
                require_project_permission(
                    actor_id, serializer.instance.project_id, "operate"
                )
            obj = serializer.save()
            record_asset_write(actor_id=actor_id, obj=obj, created=False, channel="API")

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
    permission_classes = [ProjectOperatorOrReadOnly]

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
        audit_channel: Literal["API", "dashboard", "MCP"] = "API",
        require_mcp_permission: bool = False,
        **kwargs: Any,
    ) -> Response:
        asset = self.get_object()
        asset_id = asset.pk
        actor_id = request.user.pk
        if asset_id is None or actor_id is None:
            raise PermissionDenied("An active account and persisted asset are required.")
        if request.method == "GET":
            return Response(describe_schedule(asset))
        data = request.data if isinstance(request.data, Mapping) else {}
        enabled = data.get("enabled")
        if not (isinstance(enabled, bool) or enabled in ("true", "false")):
            return Response({"detail": "A boolean enabled value is required."}, status=400)
        enabled = enabled is True or enabled == "true"
        if enabled and asset.kind == Asset.Kind.IP_ADDRESS and not request.user.is_superuser:
            raise PermissionDenied("Only administrators can authorize IP scan schedules.")
        if enabled and data.get("confirm") is not True and data.get("confirm") != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        expected_source = data.get("source_fingerprint")
        if enabled and not isinstance(expected_source, str):
            return Response({"detail": "Review the source before authorizing it."}, status=400)
        dispatch_failed = False
        with transaction.atomic():
            if require_mcp_permission:
                lock_mcp_permission("allow_scan_scheduling")
                if not get_effective_config().mcp.enabled:
                    raise PermissionDenied("MCP is disabled.")
            lock_project_operator(request.user, asset_id)
            if require_mcp_permission and not get_user_model().objects.filter(
                pk=actor_id, is_active=True, is_staff=True
            ).exists():
                raise PermissionDenied("MCP operator authorization was revoked.")
            asset = Asset.objects.select_for_update().get(pk=asset_id)
            if (
                enabled and asset.kind == Asset.Kind.IP_ADDRESS
                and not get_user_model().objects.filter(
                    pk=actor_id, is_active=True, is_superuser=True
                ).exists()
            ):
                raise PermissionDenied("Only administrators can authorize IP scan schedules.")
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
            except IPScanRateLimitError as error:
                return Response({"detail": str(error)}, status=429)
            except ScanAssetInvalid as error:
                return Response({"detail": str(error)}, status=400)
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
                actor_id=request.user.pk,
            )
        )


class RepositoryViewSet(LimitOffsetListMixin, ConfirmedDeletionViewSet[Repository]):
    """List and manage configured GitHub repositories."""

    queryset = Repository.objects.select_related("asset").all()
    serializer_class = RepositorySerializer
    permission_classes = [ProjectOperatorOrReadOnly]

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
    permission_classes = [ProjectOperatorOrReadOnly]

    def filter_queryset(self, queryset: Any) -> Any:
        search = self.request.query_params.get("search")
        if search:
            search = search.strip()[:200]
            if search:
                queryset = queryset.filter(image_reference__icontains=search)
        return queryset.order_by("image_reference", "id")


class IPTargetViewSet(LimitOffsetListMixin, ConfirmedDeletionViewSet[IPTarget]):
    queryset = IPTarget.objects.select_related("asset").all()
    serializer_class = IPTargetSerializer
    permission_classes = [ProjectOperatorOrReadOnly]

    @action(detail=True, methods=["post"])
    def authorization(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        target = self.get_object()
        data = request.data if isinstance(request.data, Mapping) else {}
        if data.get("confirm") is not True and data.get("confirm") != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        operation = data.get("operation")
        if operation not in ("authorize", "revoke"):
            return Response({"detail": "Invalid authorization operation."}, status=400)
        try:
            revision = int(data.get("source_revision", ""))
            target = set_ip_authorization(
                asset_id=target.asset_id, actor=request.user,
                reference=data.get("reference", ""), expected_revision=revision,
                enabled=operation == "authorize",
            )
        except (ValueError, TypeError) as error:
            return Response({"detail": str(error)}, status=400)
        except (Asset.DoesNotExist, IPTarget.DoesNotExist):
            return Response({"detail": "The target no longer exists."}, status=409)
        return Response(self.get_serializer(target).data)

    @action(detail=True, methods=["get"])
    def history(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        target = self.get_object()
        try:
            limit = int(request.query_params.get("limit", 50))
            offset = int(request.query_params.get("offset", 0))
        except ValueError:
            return Response({"detail": "Invalid pagination."}, status=400)
        if not 1 <= limit <= 100 or offset < 0:
            return Response({"detail": "Invalid pagination."}, status=400)
        events = IPAuthorizationEvent.objects.filter(asset_id_snapshot=target.asset_id).order_by(
            "-created_at", "-id"
        )
        return Response({
            "total": events.count(), "limit": limit, "offset": offset,
            "items": list(events.values(
                "id", "actor_id", "address", "source_revision", "outcome",
                "reference", "scope_sha256", "created_at", "authorized_until",
            )[offset:offset + limit]),
        })

    @extend_schema(operation_id="ip_target_history_event_retrieve")
    @action(detail=True, methods=["get"], url_path=r"history/(?P<event_id>\d+)")
    def history_event(
        self, request: Request, event_id: str | None = None, *args: Any, **kwargs: Any
    ) -> Response:
        target = self.get_object()
        if event_id is None:
            return Response({"detail": "Authorization event not found."}, status=404)
        event = IPAuthorizationEvent.objects.filter(
            asset_id_snapshot=target.asset_id, pk=event_id
        ).values(
            "id", "actor_id", "address", "source_revision", "outcome", "reference",
            "scope", "scope_sha256", "created_at", "authorized_until",
        ).first()
        if event is None:
            return Response({"detail": "Authorization event not found."}, status=404)
        return Response(event)


class WebTargetViewSet(LimitOffsetListMixin, ConfirmedDeletionViewSet[WebTarget]):
    """Manage registered web targets and explicit, audited ownership checks."""

    queryset = WebTarget.objects.select_related("asset").all()
    serializer_class = WebTargetSerializer
    permission_classes = [ProjectOperatorOrReadOnly]

    def filter_queryset(self, queryset: Any) -> Any:
        search = self.request.query_params.get("search", "").strip()[:200]
        if search:
            queryset = queryset.filter(host__icontains=search)
        return queryset.order_by("host", "id")

    @action(detail=True, methods=["get", "post"], permission_classes=[ProjectOperatorOrReadOnly])
    @method_decorator(never_cache)
    def openapi(
        self, request: Request, *args: Any,
        audit_channel: Literal["API", "dashboard", "MCP"] = "API",
        require_mcp_permission: bool = False,
        **kwargs: Any,
    ) -> Response:
        """Store an operator-provided document without ever returning its contents."""
        if not (request.user.is_staff or request.user.is_superuser):
            raise PermissionDenied("Only operators can manage OpenAPI documents.")
        target = self.get_object()
        if target.asset.kind != Asset.Kind.WEB_SERVICE:
            return Response({"detail": "OpenAPI requires a web service asset."}, status=400)
        if request.method == "GET":
            document = OpenAPIDocument.objects.filter(target=target).first()
            return Response(
                {
                    "present": document is not None,
                    "sha256": document.sha256 if document else None,
                    "uploaded_at": document.uploaded_at if document else None,
                    "current_scope": (
                        document.target_revision == target.source_revision if document else None
                    ),
                    "source_revision": target.source_revision,
                }
            )
        data = request.data if isinstance(request.data, Mapping) else {}
        if data.get("confirm") is not True and data.get("confirm") != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        operation = data.get("operation", "upload")
        if operation not in ("upload", "delete"):
            return Response({"detail": "Invalid operation."}, status=400)
        try:
            expected_revision = int(data.get("source_revision", ""))
        except (ValueError, TypeError):
            return Response(
                {"detail": "Review the target scope before changing the document."}, status=400
            )
        content = None
        if operation == "upload":
            from ciclosec.scanners.spectral import (
                MAX_OPENAPI_BYTES,
                SpectralError,
                validate_openapi,
            )

            upload = request.FILES.get("file")
            if upload is None or upload.size > MAX_OPENAPI_BYTES:
                return Response(
                    {"detail": "An OpenAPI file within the size limit is required."}, status=400
                )
            content = upload.read(MAX_OPENAPI_BYTES + 1)
            try:
                validate_openapi(content)
            except SpectralError:
                return Response(
                    {"detail": "Invalid OpenAPI document or unsupported references."}, status=400
                )
        with transaction.atomic():
            if require_mcp_permission:
                lock_mcp_permission("allow_openapi_management")
                if not get_effective_config().mcp.enabled:
                    raise PermissionDenied("MCP is disabled.")
            lock_active_operator(request.user)
            if require_mcp_permission and not get_user_model().objects.filter(
                pk=request.user.pk, is_active=True, is_staff=True
            ).exists():
                raise PermissionDenied("MCP operator authorization was revoked.")
            asset = Asset.objects.select_for_update().get(pk=target.asset_id)
            target = WebTarget.objects.select_for_update().get(pk=target.pk, asset=asset)
            if asset.kind != Asset.Kind.WEB_SERVICE or target.source_revision != expected_revision:
                return Response({"detail": "The target has changed."}, status=409)
            if content is not None:
                OpenAPIDocument.objects.update_or_create(
                    target=target,
                    defaults={
                        "content": content,
                        "sha256": hashlib.sha256(content).hexdigest(),
                        "target_revision": target.source_revision,
                        "uploaded_by_id": request.user.pk,
                    },
                )
            else:
                OpenAPIDocument.objects.filter(target=target).delete()
            target.openapi_revision += 1
            target.save(update_fields=["openapi_revision"])
            record_asset_write(
                actor_id=request.user.pk, obj=target, created=False, channel=audit_channel
            )
        return Response({"present": content is not None})

    @action(detail=True, methods=["post"])
    def challenge(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        target = self.get_object()
        data = request.data if isinstance(request.data, Mapping) else {}
        if data.get("confirm") is not True and data.get("confirm") != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        try:
            target = create_web_challenge(
                asset_id=target.asset_id, actor=request.user, method=data.get("method", "")
            )
        except ValueError as error:
            return Response({"detail": str(error)}, status=400)
        except (Asset.DoesNotExist, WebTarget.DoesNotExist):
            return Response({"detail": "The target no longer exists."}, status=409)
        return Response(self.get_serializer(target).data)

    @action(detail=True, methods=["post"])
    def verify(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        target = self.get_object()
        data = request.data if isinstance(request.data, Mapping) else {}
        if data.get("confirm") is not True and data.get("confirm") != "true":
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        try:
            result = complete_web_verification(asset_id=target.asset_id, actor=request.user)
        except (Asset.DoesNotExist, WebTarget.DoesNotExist):
            return Response({"detail": "The target no longer exists."}, status=409)
        return Response(
            {"result": result},
            status={"verified": 200, "mismatch": 422, "unavailable": 503, "stale": 409}[result],
        )

    @action(detail=True, methods=["get"])
    def history(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        target = self.get_object()
        return self._history_response(target, request)

    def _history_response(self, target: WebTarget, request: Request) -> Response:
        try:
            limit = int(request.query_params.get("limit", 50))
            offset = int(request.query_params.get("offset", 0))
        except (TypeError, ValueError):
            return Response({"detail": "Invalid pagination."}, status=400)
        if not 1 <= limit <= 100 or offset < 0:
            return Response({"detail": "Invalid pagination."}, status=400)
        events = target.asset.verification_events.order_by("-created_at", "-id")
        return Response(
            {
                "total": events.count(),
                "limit": limit,
                "offset": offset,
                "items": list(
                    events.values(
                        "id",
                        "actor_id",
                        "host",
                        "source_revision",
                        "method",
                        "outcome",
                        "created_at",
                        "verified_until",
                    )[offset : offset + limit]
                ),
            }
        )

    @action(detail=True, methods=["get"])
    def export(self, request: Request, *args: Any, **kwargs: Any) -> Response | JsonResponse:
        target = self.get_object()
        history = self._history_response(target, request)
        if history.status_code != 200:
            return history
        data = dict(self.get_serializer(target).data)
        for field in ("challenge", "challenge_method", "challenge_expires_at"):
            data.pop(field, None)
        response = JsonResponse({"target": data, "history": history.data})
        response["Content-Disposition"] = (
            f'attachment; filename="web-target-{target.asset_id}.json"'
        )
        return response
