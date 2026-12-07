"""Paginated, access-scoped SBOM inventory endpoints."""

import builtins
import csv

from django.db import transaction
from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.common.permissions import ActiveAuthenticated
from ciclosec.findings.services import search_component_impact
from ciclosec.inventory.models import ComponentLicenseDeclaration
from ciclosec.inventory.services import (
    compare_sbom_inventories,
    export_asset_licenses,
    get_license_catalog,
    get_sbom_dependency_graph,
    list_asset_licenses,
    list_asset_services,
    list_license_groups,
)


class ComponentImpactQuerySerializer(serializers.Serializer[dict[str, object]]):
    purl = serializers.CharField(required=False, allow_blank=False, max_length=512)
    name = serializers.CharField(required=False, allow_blank=False, max_length=512)
    version = serializers.CharField(required=False, allow_blank=False, max_length=512)
    vulnerability = serializers.CharField(required=False, allow_blank=False, max_length=512)
    limit = serializers.IntegerField(required=False, default=25, min_value=1, max_value=100)
    offset = serializers.IntegerField(required=False, default=0, min_value=0)

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        if not any(attrs.get(key) for key in ("purl", "name", "version", "vulnerability")):
            raise serializers.ValidationError(
                "At least one of purl, name, version, or vulnerability is required."
            )
        return attrs


class ComponentImpactVulnerabilitySerializer(serializers.Serializer[dict[str, object]]):
    finding_id = serializers.IntegerField()
    vulnerability_id = serializers.IntegerField(allow_null=True)
    canonical_id = serializers.CharField(allow_null=True)
    external_id = serializers.CharField()
    affected_status = serializers.CharField()
    severity = serializers.CharField()


class ComponentImpactSummarySerializer(serializers.Serializer[dict[str, object]]):
    occurrence_id = serializers.IntegerField()
    sbom_document_id = serializers.IntegerField()
    scan_run_id = serializers.IntegerField()
    asset_id = serializers.IntegerField()
    asset_name = serializers.CharField()
    project_id = serializers.IntegerField(allow_null=True)
    project_name = serializers.CharField(allow_null=True)
    project_version_id = serializers.IntegerField(allow_null=True)
    project_version = serializers.CharField(allow_null=True)
    purl = serializers.CharField(allow_null=True)
    ecosystem = serializers.CharField()
    name = serializers.CharField()
    version = serializers.CharField()
    relationship = serializers.CharField()
    scope = serializers.CharField()
    vulnerabilities = ComponentImpactVulnerabilitySerializer(many=True)


class ComponentImpactResponseSerializer(serializers.Serializer[dict[str, object]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = ComponentImpactSummarySerializer(many=True)


class SBOMGraphQuerySerializer(serializers.Serializer[dict[str, object]]):
    sbom_document_id = serializers.IntegerField(min_value=1)
    max_depth = serializers.IntegerField(required=False, default=3, min_value=0, max_value=10)
    max_nodes = serializers.IntegerField(required=False, default=200, min_value=1, max_value=500)


class SBOMGraphNodeSerializer(serializers.Serializer[dict[str, object]]):
    occurrence_id = serializers.IntegerField()
    bom_ref = serializers.CharField()
    component_id = serializers.IntegerField()
    purl = serializers.CharField(allow_null=True)
    ecosystem = serializers.CharField()
    name = serializers.CharField()
    version = serializers.CharField()
    relationship = serializers.CharField()
    scope = serializers.CharField()


class SBOMGraphEdgeSerializer(serializers.Serializer[dict[str, object]]):
    source_occurrence_id = serializers.IntegerField()
    target_occurrence_id = serializers.IntegerField()


class SBOMGraphResponseSerializer(serializers.Serializer[dict[str, object]]):
    sbom_document_id = serializers.IntegerField()
    scan_run_id = serializers.IntegerField()
    format = serializers.CharField()
    max_depth = serializers.IntegerField()
    max_nodes = serializers.IntegerField()
    root_occurrence_ids = serializers.ListField(child=serializers.IntegerField())
    nodes = SBOMGraphNodeSerializer(many=True)
    edges = SBOMGraphEdgeSerializer(many=True)
    unknown_occurrence_count = serializers.IntegerField()
    truncated = serializers.BooleanField()
    incomplete = serializers.BooleanField()
    cycle_detected = serializers.BooleanField()


class SBOMCompareQuerySerializer(serializers.Serializer[dict[str, object]]):
    before_sbom_document_id = serializers.IntegerField(min_value=1)
    after_sbom_document_id = serializers.IntegerField(min_value=1)
    limit = serializers.IntegerField(required=False, default=50, min_value=1, max_value=100)
    offset = serializers.IntegerField(required=False, default=0, min_value=0)


class SBOMCompareCountsSerializer(serializers.Serializer[dict[str, object]]):
    added = serializers.IntegerField()
    removed = serializers.IntegerField()
    updated = serializers.IntegerField()
    relationship_changed = serializers.IntegerField()
    ambiguous = serializers.IntegerField()


class SBOMCompareChangeSerializer(serializers.Serializer[dict[str, object]]):
    kind = serializers.CharField()
    identity = serializers.CharField()
    identity_type = serializers.CharField()
    reason = serializers.CharField(required=False)
    before_count = serializers.IntegerField(required=False)
    after_count = serializers.IntegerField(required=False)
    before = serializers.JSONField(allow_null=True)
    after = serializers.JSONField(allow_null=True)
    relationship_changed = serializers.BooleanField(required=False)
    version_ambiguous = serializers.BooleanField(required=False)


class SBOMCompareResponseSerializer(serializers.Serializer[dict[str, object]]):
    before_sbom_document_id = serializers.IntegerField()
    after_sbom_document_id = serializers.IntegerField()
    counts = SBOMCompareCountsSerializer()
    ambiguous_relationships = serializers.IntegerField()
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = SBOMCompareChangeSerializer(many=True)


class LicenseInventoryQuerySerializer(serializers.Serializer[dict[str, object]]):
    asset_id = serializers.IntegerField(min_value=1)
    scan_run_id = serializers.IntegerField(required=False, min_value=1)
    limit = serializers.IntegerField(required=False, default=100, min_value=1, max_value=100)
    offset = serializers.IntegerField(required=False, default=0, min_value=0)
    status = serializers.ChoiceField(
        required=False,
        choices=ComponentLicenseDeclaration.Status.choices,
    )


class ServiceInventoryQuerySerializer(serializers.Serializer[dict[str, object]]):
    asset_id = serializers.IntegerField(min_value=1)
    scan_run_id = serializers.IntegerField(required=False, min_value=1)
    limit = serializers.IntegerField(required=False, default=100, min_value=1, max_value=100)
    offset = serializers.IntegerField(required=False, default=0, min_value=0)
    include_endpoints = serializers.BooleanField(required=False, default=False)


class LicenseInventoryExportQuerySerializer(serializers.Serializer[dict[str, object]]):
    asset_id = serializers.IntegerField(min_value=1)
    scan_run_id = serializers.IntegerField(required=False, min_value=1)


class LicenseDeclarationResponseSerializer(serializers.Serializer[dict[str, object]]):
    provenance = serializers.CharField()
    source_location = serializers.CharField()
    raw_value = serializers.JSONField(allow_null=True)
    expression = serializers.CharField()
    normalized_expression = serializers.CharField()
    status = serializers.CharField()
    license_identifiers = serializers.ListField(child=serializers.CharField())
    unresolved_identifiers = serializers.ListField(child=serializers.CharField())
    catalog = serializers.DictField()
    groups = serializers.ListField(child=serializers.CharField())


class LicenseInventoryItemSerializer(serializers.Serializer[dict[str, object]]):
    occurrence_id = serializers.IntegerField()
    component_id = serializers.IntegerField()
    name = serializers.CharField()
    ecosystem = serializers.CharField()
    purl = serializers.CharField(allow_null=True)
    version = serializers.CharField()
    relationship = serializers.CharField()
    scope = serializers.CharField()
    declarations = LicenseDeclarationResponseSerializer(many=True)


class LicenseInventoryResponseSerializer(serializers.Serializer[dict[str, object]]):
    asset_id = serializers.IntegerField()
    scan_run_id = serializers.IntegerField(allow_null=True)
    sbom_format = serializers.CharField(allow_null=True)
    sbom_checksum_sha256 = serializers.CharField(allow_null=True)
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = LicenseInventoryItemSerializer(many=True)


class ServiceDataFlowSerializer(serializers.Serializer[dict[str, object]]):
    flow = serializers.CharField()
    classification = serializers.CharField()
    source_refs = serializers.ListField(child=serializers.CharField())
    destination_refs = serializers.ListField(child=serializers.CharField())


class ServiceInventoryItemSerializer(serializers.Serializer[dict[str, object]]):
    id = serializers.IntegerField()
    bom_ref = serializers.CharField()
    group = serializers.CharField()
    name = serializers.CharField()
    version = serializers.CharField()
    description = serializers.CharField()
    provider_name = serializers.CharField()
    provider_urls = serializers.ListField(child=serializers.CharField())
    provider_url_count = serializers.IntegerField()
    authenticated = serializers.BooleanField(allow_null=True)
    x_trust_boundary = serializers.BooleanField(allow_null=True)
    endpoints = serializers.ListField(child=serializers.CharField())
    endpoint_count = serializers.IntegerField()
    endpoints_redacted = serializers.BooleanField()
    data_flows = ServiceDataFlowSerializer(many=True)


class ServiceInventoryResponseSerializer(serializers.Serializer[dict[str, object]]):
    asset_id = serializers.IntegerField()
    scan_run_id = serializers.IntegerField(allow_null=True)
    sbom_document_id = serializers.IntegerField(allow_null=True)
    sbom_format = serializers.CharField(allow_null=True)
    sbom_checksum_sha256 = serializers.CharField(allow_null=True)
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = ServiceInventoryItemSerializer(many=True)


class LicenseCatalogResponseSerializer(serializers.Serializer[dict[str, object]]):
    snapshot_id = serializers.IntegerField()
    spdx_version = serializers.CharField()
    provider_version = serializers.CharField()
    checksum_sha256 = serializers.CharField()
    source_url = serializers.URLField()
    attribution = serializers.CharField()
    identifiers = serializers.ListField(child=serializers.DictField())


class LicenseGroupResponseSerializer(serializers.Serializer[dict[str, object]]):
    id = serializers.IntegerField()
    name = serializers.CharField()
    description = serializers.CharField()
    license_identifiers = serializers.ListField(child=serializers.CharField())


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class LicenseInventoryAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[LicenseInventoryQuerySerializer],
        responses=LicenseInventoryResponseSerializer,
    )
    def get(self, request: Request) -> Response:
        allowed = set(LicenseInventoryQuerySerializer().fields)
        if (
            set(request.query_params) - allowed
            or any(len(request.query_params.getlist(key)) != 1 for key in request.query_params)
        ):
            raise ValidationError({"detail": "Unsupported or repeated query parameter."})
        query = LicenseInventoryQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = list_asset_licenses(
                **query.validated_data,
                actor_id=request.user.pk,
            )
        except ValueError as error:
            raise NotFound(str(error)) from error
        return Response(result)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ServiceInventoryAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[ServiceInventoryQuerySerializer],
        responses=ServiceInventoryResponseSerializer,
    )
    def get(self, request: Request) -> Response:
        allowed = set(ServiceInventoryQuerySerializer().fields)
        if (
            set(request.query_params) - allowed
            or any(len(request.query_params.getlist(key)) != 1 for key in request.query_params)
        ):
            raise ValidationError({"detail": "Unsupported or repeated query parameter."})
        query = ServiceInventoryQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = list_asset_services(
                **query.validated_data,
                actor_id=request.user.pk,
            )
        except ValueError as error:
            raise NotFound(str(error)) from error
        except PermissionError:
            raise PermissionDenied("SBOM export permission is required.") from None
        return Response(result)


@method_decorator(never_cache, name="dispatch")
class LicenseCatalogAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(responses=LicenseCatalogResponseSerializer)
    def get(self, request: Request) -> Response:
        return Response(get_license_catalog())


@method_decorator(never_cache, name="dispatch")
class LicenseGroupsAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(responses=LicenseGroupResponseSerializer(many=True))
    def get(self, request: Request) -> Response:
        return Response(list_license_groups())


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class LicenseInventoryExportAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[LicenseInventoryExportQuerySerializer],
        responses={200: OpenApiTypes.BINARY},
    )
    def get(self, request: Request) -> HttpResponse:
        allowed = set(LicenseInventoryExportQuerySerializer().fields)
        if (
            set(request.query_params) - allowed
            or any(len(request.query_params.getlist(key)) != 1 for key in request.query_params)
        ):
            raise ValidationError({"detail": "Unsupported or repeated query parameter."})
        query = LicenseInventoryExportQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        actor_id = request.user.pk
        if actor_id is None:
            raise PermissionDenied("An active account is required.")
        try:
            header, rows = export_asset_licenses(
                **query.validated_data,
                actor_id=actor_id,
                channel="API",
            )
        except ValueError as error:
            raise NotFound(str(error)) from error
        except builtins.PermissionError:
            raise PermissionDenied("SBOM export permission is required.") from None
        response = HttpResponse(content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = 'attachment; filename="sbom-licenses.csv"'
        writer = csv.writer(response)
        writer.writerow(header)
        writer.writerows(rows)
        return response


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ComponentImpactAPIView(APIView):
    """Search package occurrences and findings without leaking unauthorized totals."""

    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[ComponentImpactQuerySerializer],
        responses=ComponentImpactResponseSerializer,
    )
    def get(self, request: Request) -> Response:
        allowed = set(ComponentImpactQuerySerializer().fields)
        unknown = set(request.query_params) - allowed
        repeated = [
            key for key in request.query_params if len(request.query_params.getlist(key)) != 1
        ]
        if unknown or repeated:
            raise ValidationError({"detail": "Unsupported or repeated query parameter."})

        query = ComponentImpactQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = search_component_impact(
                **query.validated_data,
                actor_id=request.user.pk,
            )
        except ValueError as error:
            raise ValidationError({"detail": str(error)}) from error
        return Response(result)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class SBOMGraphAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[SBOMGraphQuerySerializer],
        responses=SBOMGraphResponseSerializer,
    )
    def get(self, request: Request) -> Response:
        allowed = set(SBOMGraphQuerySerializer().fields)
        unknown = set(request.query_params) - allowed
        repeated = [
            key for key in request.query_params if len(request.query_params.getlist(key)) != 1
        ]
        if unknown or repeated:
            raise ValidationError({"detail": "Unsupported or repeated query parameter."})

        query = SBOMGraphQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = get_sbom_dependency_graph(
                **query.validated_data,
                actor_id=request.user.pk,
            )
        except ValueError as error:
            raise ValidationError({"detail": str(error)}) from error
        return Response(result)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class SBOMCompareAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(
        parameters=[SBOMCompareQuerySerializer],
        responses=SBOMCompareResponseSerializer,
    )
    def get(self, request: Request) -> Response:
        allowed = set(SBOMCompareQuerySerializer().fields)
        unknown = set(request.query_params) - allowed
        repeated = [
            key for key in request.query_params if len(request.query_params.getlist(key)) != 1
        ]
        if unknown or repeated:
            raise ValidationError({"detail": "Unsupported or repeated query parameter."})

        query = SBOMCompareQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = compare_sbom_inventories(
                **query.validated_data,
                actor_id=request.user.pk,
            )
        except ValueError as error:
            raise ValidationError({"detail": str(error)}) from error
        return Response(result)
