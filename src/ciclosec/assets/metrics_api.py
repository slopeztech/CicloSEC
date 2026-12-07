"""Authenticated REST APIs for project metric snapshots and comparisons."""

from typing import Any

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import serializers, status
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets import metrics
from ciclosec.assets.models import Project, ProjectMetricSnapshot
from ciclosec.common.permissions import ActiveAuthenticated


class ProjectMetricSnapshotQuery(serializers.Serializer[dict[str, Any]]):
    project_version_id = serializers.IntegerField(min_value=1, required=False)
    limit = serializers.IntegerField(min_value=1, max_value=100, default=50)
    offset = serializers.IntegerField(min_value=0, default=0)


class ProjectMetricSnapshotCapture(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    project_version_id = serializers.IntegerField(min_value=1, required=False)


class ProjectMetricSnapshotComparisonQuery(serializers.Serializer[dict[str, Any]]):
    before_id = serializers.IntegerField(min_value=1)
    after_id = serializers.IntegerField(min_value=1)


class ProjectMetricBadgeQuery(serializers.Serializer[dict[str, Any]]):
    project_version_id = serializers.IntegerField(min_value=1, required=False)


def _actor_id(request: Request) -> int:
    if request.user.pk is None:
        raise PermissionDenied("An active account is required.")
    return request.user.pk


def _api_validation(error: DjangoValidationError) -> ValidationError:
    detail = error.message_dict if hasattr(error, "message_dict") else error.messages
    return ValidationError(detail)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ProjectMetricSnapshotCollectionAPIView(APIView):
    permission_classes = [ActiveAuthenticated]
    parser_classes = [JSONParser]

    @extend_schema(
        parameters=[ProjectMetricSnapshotQuery],
        responses=serializers.DictField(),
    )
    def get(self, request: Request, project_id: int) -> Response:
        query = ProjectMetricSnapshotQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = metrics.list_project_metric_snapshots(
                actor_id=_actor_id(request),
                project_id=project_id,
                **query.validated_data,
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except Project.DoesNotExist:
            raise NotFound("Project not found.") from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(result)

    @extend_schema(
        request=ProjectMetricSnapshotCapture,
        responses={201: serializers.DictField(), 400: None, 403: None, 404: None},
    )
    def post(self, request: Request, project_id: int) -> Response:
        serializer = ProjectMetricSnapshotCapture(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if data.pop("confirm") is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            result = metrics.capture_project_metric_snapshot(
                actor_id=_actor_id(request),
                project_id=project_id,
                **data,
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except Project.DoesNotExist:
            raise NotFound("Project not found.") from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(result, status=status.HTTP_201_CREATED)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ProjectMetricSnapshotCompareAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[ProjectMetricSnapshotComparisonQuery],
        responses=serializers.DictField(),
    )
    def get(self, request: Request, project_id: int) -> Response:
        query = ProjectMetricSnapshotComparisonQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = metrics.compare_project_metric_snapshots(
                actor_id=_actor_id(request),
                project_id=project_id,
                **query.validated_data,
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except Project.DoesNotExist:
            raise NotFound("Project not found.") from None
        except ProjectMetricSnapshot.DoesNotExist:
            raise NotFound("Snapshot not found.") from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(result)


@method_decorator(never_cache, name="dispatch")
class ProjectMetricBadgeAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[ProjectMetricBadgeQuery],
        responses={(200, "image/svg+xml"): OpenApiTypes.BINARY, 403: None, 404: None},
    )
    def get(self, request: Request, project_id: int) -> HttpResponse | Response:
        query = ProjectMetricBadgeQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        if set(request.query_params) - {"project_version_id"} or any(
            len(request.query_params.getlist(key)) != 1 for key in request.query_params
        ):
            raise ValidationError("Unsupported or repeated badge parameter.")
        try:
            trend = metrics.get_project_metric_trend(
                actor_id=_actor_id(request),
                project_id=project_id,
                project_version_id=query.validated_data.get("project_version_id"),
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except Project.DoesNotExist:
            raise NotFound("Project not found.") from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        if trend is None:
            raise NotFound("No metric snapshot is available for this scope.")
        latest_metrics = trend["latest"]["metrics"]
        vulnerabilities = latest_metrics.get("vulnerabilities")
        total = vulnerabilities.get("total") if isinstance(vulnerabilities, dict) else None
        if type(total) is not int or total < 0:
            return Response(
                {"detail": "Metric snapshot data is unavailable."},
                status=503,
            )

        label = "Vulnerabilidades"
        value = str(total)
        label_width = 116
        value_width = max(28, len(value) * 8 + 12)
        width = label_width + value_width
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" role="img" '
            f'aria-label="CicloSec: {label} {value}" width="{width}" height="20" '
            f'viewBox="0 0 {width} 20">'
            f'<rect width="{label_width}" height="20" rx="3" fill="#555"/>'
            f'<rect x="{label_width}" width="{value_width}" height="20" rx="3" fill="#19647e"/>'
            '<g fill="#fff" font-family="Verdana,Geneva,sans-serif" font-size="11">'
            f'<text x="7" y="14">{label}</text>'
            f'<text x="{label_width + 6}" y="14">{value}</text>'
            "</g></svg>"
        )
        response = HttpResponse(svg, content_type="image/svg+xml; charset=utf-8")
        response["Cache-Control"] = "private, no-store"
        response["Content-Security-Policy"] = "default-src 'none'; style-src 'none'; sandbox"
        response["X-Content-Type-Options"] = "nosniff"
        return response
