"""Project-scoped CI SBOM import endpoints."""

from typing import Any

from django.contrib.admin.models import CHANGE, LogEntry
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.http import HttpResponse, QueryDict
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, NotFound, ValidationError
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets.ci_identities import CIAction, authenticate_ci_identity
from ciclosec.assets.models import Asset, CIIdentity, ProjectVersion
from ciclosec.common.settings_service import get_effective_config
from ciclosec.inventory.imports import (
    ImportConflict,
    ImportQueueFull,
    create_ci_import,
)
from ciclosec.inventory.limits import MAX_CI_REQUEST_BYTES, MAX_SBOM_SIZE_BYTES
from ciclosec.inventory.models import SBOMDocument, SBOMImport, VEXDocument
from ciclosec.inventory.sbom import SBOMValidationError, export_original_sbom
from ciclosec.inventory.vex import VEXValidationError, import_vex_document, vex_document_result

_AUTH_HEADER = OpenApiParameter(
    "Authorization", str, OpenApiParameter.HEADER, required=True,
    description="Bearer CI token scoped to this project.",
)


class CIImportInput(serializers.Serializer[dict[str, Any]]):
    asset_id = serializers.IntegerField(min_value=1)
    version_id = serializers.IntegerField(min_value=1)
    idempotency_key = serializers.CharField(max_length=128)
    format = serializers.ChoiceField(choices=SBOMDocument.Format.choices)
    file = serializers.FileField()


class CIImportResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    status = serializers.ChoiceField(choices=SBOMImport.Status.choices)
    error_code = serializers.CharField(allow_blank=True)
    asset_id = serializers.IntegerField()
    project_version_id = serializers.IntegerField()
    scan_run_id = serializers.IntegerField(allow_null=True)
    checksum_sha256 = serializers.CharField()
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


def _token(request: Request) -> str:
    header = request.headers.get("Authorization", "")
    parts = header.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise AuthenticationFailed("A CI bearer credential is required.")
    return parts[1]


def _authorize(token: str, project_id: int, action: CIAction) -> CIIdentity:
    try:
        return authenticate_ci_identity(token, project_id, action)
    except DjangoPermissionDenied:
        raise AuthenticationFailed("Invalid or unauthorized CI credential.") from None


def _result(job: SBOMImport) -> dict[str, Any]:
    return {
        "id": job.pk, "status": job.status, "error_code": job.error_code,
        "asset_id": job.asset_id, "project_version_id": job.project_version_id,
        "scan_run_id": job.scan_run_id, "checksum_sha256": job.checksum_sha256,
        "created_at": job.created_at, "updated_at": job.updated_at,
    }


@method_decorator(never_cache, name="dispatch")
class CIApiView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get_authenticate_header(self, request: Request) -> str:
        return "Bearer"


class CIImportsView(CIApiView):
    parser_classes = [MultiPartParser]

    @extend_schema(
        parameters=[_AUTH_HEADER], request=CIImportInput,
        responses={
            202: CIImportResult, 400: None, 401: None, 409: None, 411: None,
            413: None, 429: None,
        },
    )
    def post(self, request: Request, project_id: int) -> Response:
        token = _token(request)
        with transaction.atomic():
            _authorize(token, project_id, "import_sbom")
        length = request.META.get("CONTENT_LENGTH", "")
        if not isinstance(length, str) or not length.isdecimal() or len(length) > 10:
            return Response({"detail": "A valid Content-Length is required."}, status=411)
        if int(length) > MAX_CI_REQUEST_BYTES:
            return Response({"detail": "Upload exceeds the size limit."}, status=413)
        data = request.data
        fields = {"asset_id", "version_id", "idempotency_key", "format", "file"}
        if (
            not isinstance(data, QueryDict)
            or set(data.keys()) != fields
            or any(len(data.getlist(field)) != 1 for field in fields)
        ):
            raise ValidationError("Exactly one value per expected field is required.")
        serializer = CIImportInput(data=data)
        serializer.is_valid(raise_exception=True)
        values = dict(serializer.validated_data)
        upload = values.pop("file")
        if upload.size > MAX_SBOM_SIZE_BYTES:
            return Response({"detail": "Upload exceeds the size limit."}, status=413)
        payload = upload.read(MAX_SBOM_SIZE_BYTES + 1)
        try:
            job = create_ci_import(
                token=token, project_id=project_id, payload=payload,
                sbom_format=values.pop("format"), **values,
            )
        except DjangoPermissionDenied:
            raise AuthenticationFailed("Invalid or unauthorized CI credential.") from None
        except (DjangoValidationError, Asset.DoesNotExist, ProjectVersion.DoesNotExist):
            raise ValidationError("Invalid import or project scope.") from None
        except ImportConflict:
            return Response({"detail": "Idempotency key conflict."}, status=409)
        except ImportQueueFull:
            return Response({"detail": "Import queue is full."}, status=429)
        return Response(_result(job), status=202)


class CIImportView(CIApiView):
    @extend_schema(parameters=[_AUTH_HEADER], responses=CIImportResult)
    def get(self, request: Request, project_id: int, pk: int) -> Response:
        with transaction.atomic():
            identity = _authorize(_token(request), project_id, "import_sbom")
            job = SBOMImport.objects.filter(pk=pk, ci_identity=identity).first()
            if job is None:
                raise NotFound("Import not found.")
            return Response(_result(job))


class CIImportDownloadView(CIApiView):
    @extend_schema(
        parameters=[_AUTH_HEADER],
        responses={200: OpenApiTypes.BINARY, 401: None, 404: None, 409: None},
    )
    def get(self, request: Request, project_id: int, pk: int) -> HttpResponse:
        with transaction.atomic():
            identity = _authorize(_token(request), project_id, "export_sbom")
            job = SBOMImport.objects.select_related("scan_run").filter(
                pk=pk, project_version__project_id=project_id
            ).first()
            if job is None:
                raise NotFound("Import not found.")
            if job.status != SBOMImport.Status.SUCCEEDED or job.scan_run is None:
                return Response({"detail": "Import has not succeeded."}, status=409)
            try:
                document = job.scan_run.sbom_documents.get(format=job.format)
            except SBOMDocument.DoesNotExist:
                return Response({"detail": "Original SBOM is unavailable."}, status=409)
            try:
                original = export_original_sbom(document)
            except SBOMValidationError:
                return Response({"detail": "Original SBOM is unavailable or invalid."}, status=409)
            LogEntry.objects.create(
                user_id=identity.created_by_id,
                content_type=ContentType.objects.get_for_model(job),
                object_id=str(job.pk),
                object_repr=f"SBOM import #{job.pk}",
                action_flag=CHANGE,
                change_message=f"CI identity #{identity.pk} SBOM download",
            )
            response = HttpResponse(original, content_type="application/json")
            response["Content-Disposition"] = 'attachment; filename="sbom.json"'
            response["X-Content-SHA256"] = document.original_checksum_sha256
            return response


class CIVEXImportInput(serializers.Serializer[dict[str, Any]]):
    asset_id = serializers.IntegerField(min_value=1)
    version_id = serializers.IntegerField(min_value=1)
    profile = serializers.ChoiceField(choices=VEXDocument.Profile.choices)
    file = serializers.FileField()


class CIVEXImportsView(CIApiView):
    parser_classes = [MultiPartParser]

    @extend_schema(
        parameters=[_AUTH_HEADER],
        request=CIVEXImportInput,
        responses={
            201: OpenApiTypes.OBJECT,
            200: OpenApiTypes.OBJECT,
            400: None,
            401: None,
            413: None,
        },
    )
    def post(self, request: Request, project_id: int) -> Response:
        token = _token(request)
        with transaction.atomic():
            identity = _authorize(token, project_id, "import_vex")
        length = request.META.get("CONTENT_LENGTH", "")
        if not isinstance(length, str) or not length.isdecimal() or len(length) > 10:
            return Response({"detail": "A valid Content-Length is required."}, status=411)
        if int(length) > MAX_CI_REQUEST_BYTES:
            return Response({"detail": "Upload exceeds the size limit."}, status=413)
        data = request.data
        fields = {"asset_id", "version_id", "profile", "file"}
        if (
            not isinstance(data, QueryDict)
            or set(data.keys()) != fields
            or any(len(data.getlist(field)) != 1 for field in fields)
        ):
            raise ValidationError("Exactly one value per expected field is required.")
        serializer = CIVEXImportInput(data=data)
        serializer.is_valid(raise_exception=True)
        values = dict(serializer.validated_data)
        upload = values.pop("file")
        maximum = get_effective_config().vex.max_document_bytes
        if upload.size > maximum:
            return Response({"detail": "Upload exceeds the size limit."}, status=413)
        payload = upload.read(maximum + 1)
        if len(payload) > maximum:
            return Response({"detail": "Upload exceeds the size limit."}, status=413)
        try:
            with transaction.atomic():
                identity = _authorize(token, project_id, "import_vex")
                asset = Asset.objects.select_for_update().filter(
                    pk=values["asset_id"], project_id=project_id
                ).first()
                version = ProjectVersion.objects.select_for_update().filter(
                    pk=values["version_id"], project_id=project_id
                ).first()
                if (
                    asset is None
                    or version is None
                    or asset.project is None
                    or asset.project.archived
                    or version.archived
                ):
                    raise DjangoValidationError("Invalid project scope.")
                document, created = import_vex_document(
                    project_version_id=version.pk,
                    profile=values["profile"],
                    payload=payload,
                    channel=VEXDocument.Channel.CI,
                    ci_identity=identity,
                )
        except DjangoPermissionDenied:
            raise AuthenticationFailed("Invalid or unauthorized CI credential.") from None
        except (DjangoValidationError, Asset.DoesNotExist, ProjectVersion.DoesNotExist):
            raise ValidationError("Invalid import or project scope.") from None
        except VEXValidationError as error:
            raise ValidationError(str(error)) from None
        return Response(vex_document_result(document), status=201 if created else 200)
