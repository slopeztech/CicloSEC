"""Authenticated REST endpoints for project-scoped VEX/VDR workflows."""

from typing import Any

from django.core.exceptions import (
    ObjectDoesNotExist,
)
from django.core.exceptions import (
    PermissionDenied as DjangoPermissionDenied,
)
from django.core.exceptions import (
    ValidationError as DjangoValidationError,
)
from django.db import transaction
from django.http import HttpResponse, QueryDict
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets.access import (
    project_ids_for_actor,
    require_asset_permission,
)
from ciclosec.assets.models import Asset, ProjectVersion
from ciclosec.common.api import ActiveSuperuser
from ciclosec.common.settings_service import get_effective_config
from ciclosec.inventory.limits import MAX_CI_REQUEST_BYTES
from ciclosec.inventory.models import VEXDocument, VEXStatement, VEXTrustedIssuer
from ciclosec.inventory.vex import (
    VEXValidationError,
    create_vex_trusted_issuer,
    export_vex_document,
    import_vex_document,
    review_vex_statement,
    revoke_vex_trusted_issuer,
    vex_document_result,
    vex_issuer_result,
    vex_statement_result,
)
from ciclosec.project.account_api import _actor_id

_SIGNATURE_ALGORITHMS = (
    "ES256", "ES384", "ES512", "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512", "Ed25519", "Ed448",
)


class IssuerInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    project_id = serializers.IntegerField(min_value=1)
    name = serializers.CharField(max_length=128)
    key_id = serializers.CharField(max_length=256)
    public_key_pem = serializers.CharField(max_length=16_384)
    allowed_algorithms = serializers.ListField(
        child=serializers.ChoiceField(choices=_SIGNATURE_ALGORITHMS),
        allow_empty=False,
        max_length=len(_SIGNATURE_ALGORITHMS),
    )


class IssuerRevokeInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()


class VEXImportInput(serializers.Serializer[dict[str, Any]]):
    asset_id = serializers.IntegerField(min_value=1)
    version_id = serializers.IntegerField(min_value=1)
    profile = serializers.ChoiceField(choices=VEXDocument.Profile.choices)
    file = serializers.FileField()


class VEXReviewInput(serializers.Serializer[dict[str, Any]]):
    status = serializers.ChoiceField(
        choices=(
            VEXStatement.ReviewStatus.ACCEPTED,
            VEXStatement.ReviewStatus.REJECTED,
        )
    )
    rationale = serializers.CharField(max_length=4000, trim_whitespace=True)


class VEXExportInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    project_id = serializers.IntegerField(min_value=1)
    version_id = serializers.IntegerField(min_value=1)
    statement_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        allow_empty=False,
        max_length=10_000,
    )
    profile = serializers.ChoiceField(choices=VEXDocument.Profile.choices)
    spec_version = serializers.ChoiceField(choices=("1.4", "1.5", "1.6", "1.7"))


def _validated(
    request: Request,
    serializer_class: type[serializers.Serializer[Any]],
) -> dict[str, Any]:
    serializer = serializer_class(data=request.data)
    serializer.is_valid(raise_exception=True)
    values = dict(serializer.validated_data)
    if "confirm" in values and values["confirm"] is not True:
        raise ValidationError({"confirm": "Explicit confirmation is required."})
    values.pop("confirm", None)
    return values


def _project_ids(actor_id: int) -> set[int] | None:
    return project_ids_for_actor(actor_id, "read")


def _require_vex_import_scope(actor_id: int, asset_id: int, version_id: int) -> int:
    asset = require_asset_permission(actor_id, asset_id, "operate")
    version = ProjectVersion.objects.select_for_update().filter(pk=version_id).first()
    if (
        version is None
        or version.project_id != asset.project_id
        or version.archived
        or asset.project is None
        or asset.project.archived
    ):
        raise ValidationError("Asset and active project version must belong to the same project.")
    if version.project_id is None:
        raise ValidationError("VEX/VDR imports require a project-scoped asset.")
    return version.pk


@method_decorator(never_cache, name="dispatch")
class VEXIssuerCollectionAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request: Request) -> Response:
        _actor_id(request)
        project_id = request.query_params.get("project_id")
        issuers = VEXTrustedIssuer.objects.all()
        if project_id:
            if not project_id.isdecimal():
                raise ValidationError({"project_id": "A numeric project ID is required."})
            issuers = issuers.filter(project_id=int(project_id))
        return Response({"items": [vex_issuer_result(item) for item in issuers]})

    @extend_schema(request=IssuerInput, responses={201: OpenApiTypes.OBJECT, 400: None, 403: None})
    def post(self, request: Request) -> Response:
        values = _validated(request, IssuerInput)
        actor_id = _actor_id(request)
        try:
            issuer = create_vex_trusted_issuer(actor_id=actor_id, **values)
        except DjangoValidationError as error:
            raise ValidationError(
                error.message_dict if hasattr(error, "message_dict") else error.messages
            ) from None
        return Response(vex_issuer_result(issuer), status=201)


@method_decorator(never_cache, name="dispatch")
class VEXIssuerRevokeAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=IssuerRevokeInput, responses={204: None, 403: None, 404: None})
    def post(self, request: Request, pk: int) -> Response:
        _validated(request, IssuerRevokeInput)
        try:
            revoke_vex_trusted_issuer(actor_id=_actor_id(request), issuer_id=pk)
        except VEXTrustedIssuer.DoesNotExist:
            raise NotFound("Trusted issuer not found.") from None
        return Response(status=204)


@method_decorator(never_cache, name="dispatch")
class VEXImportsAPIView(APIView):
    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser]

    @extend_schema(
        parameters=[
            OpenApiParameter("limit", int, OpenApiParameter.QUERY),
            OpenApiParameter("offset", int, OpenApiParameter.QUERY),
        ],
        responses=OpenApiTypes.OBJECT,
    )
    def get(self, request: Request) -> Response:
        actor_id = _actor_id(request)
        allowed_projects = _project_ids(actor_id)
        documents = VEXDocument.objects.select_related("issuer", "project_version")
        if allowed_projects is not None:
            documents = documents.filter(project_id__in=allowed_projects)
        try:
            limit = min(100, max(1, int(request.query_params.get("limit", "50"))))
            offset = max(0, int(request.query_params.get("offset", "0")))
        except ValueError:
            raise ValidationError({"pagination": "limit and offset must be integers."}) from None
        total = documents.count()
        items = list(documents.order_by("-imported_at", "-pk")[offset : offset + limit])
        return Response({
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [vex_document_result(item) for item in items],
        })

    @extend_schema(
        request=VEXImportInput,
        responses={
            201: OpenApiTypes.OBJECT,
            200: OpenApiTypes.OBJECT,
            400: None,
            403: None,
            413: None,
        },
    )
    def post(self, request: Request) -> Response:
        content_length = request.META.get("CONTENT_LENGTH", "")
        if not isinstance(content_length, str) or not content_length.isdecimal():
            return Response({"detail": "A valid Content-Length is required."}, status=411)
        if int(content_length) > MAX_CI_REQUEST_BYTES:
            return Response({"detail": "Upload exceeds the request size limit."}, status=413)
        values = _validated(request, VEXImportInput)
        upload = values.pop("file")
        maximum = get_effective_config().vex.max_document_bytes
        if upload.size > maximum:
            return Response({"detail": "Upload exceeds the request size limit."}, status=413)
        payload = upload.read(maximum + 1)
        if len(payload) > maximum:
            return Response({"detail": "Upload exceeds the request size limit."}, status=413)
        fields = {"asset_id", "version_id", "profile", "file"}
        if (
            not isinstance(request.data, QueryDict)
            or set(request.data.keys()) != fields
            or any(len(request.data.getlist(field)) != 1 for field in fields)
        ):
            raise ValidationError("Exactly one value per expected field is required.")
        actor_id = _actor_id(request)
        try:
            with transaction.atomic():
                version_id = _require_vex_import_scope(
                    actor_id, values["asset_id"], values["version_id"]
                )
                document, created = import_vex_document(
                    project_version_id=version_id,
                    profile=values["profile"],
                    payload=payload,
                    channel=VEXDocument.Channel.API,
                    actor_id=actor_id,
                )
        except DjangoValidationError as error:
            raise ValidationError(
                error.message_dict if hasattr(error, "message_dict") else error.messages
            ) from None
        except VEXValidationError as error:
            raise ValidationError(str(error)) from None
        except PermissionError:
            raise PermissionDenied("VEX/VDR import is not authorized.") from None
        except Asset.DoesNotExist:
            raise NotFound("Asset not found.") from None
        return Response(
            vex_document_result(document),
            status=201 if created else 200,
            headers={"Idempotent-Replay": "false" if created else "true"},
        )


@method_decorator(never_cache, name="dispatch")
class VEXImportDetailAPIView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(responses={200: OpenApiTypes.OBJECT, 404: None})
    def get(self, request: Request, pk: int) -> Response:
        actor_id = _actor_id(request)
        projects = _project_ids(actor_id)
        query = VEXDocument.objects.filter(pk=pk)
        if projects is not None:
            query = query.filter(project_id__in=projects)
        document = query.first()
        if document is None:
            raise NotFound("VEX/VDR import not found.")
        statements = document.statements.order_by("position", "pk")
        return Response({
            **vex_document_result(document),
            "statements": [vex_statement_result(item) for item in statements],
        })


@method_decorator(never_cache, name="dispatch")
class VEXStatementReviewAPIView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        request=VEXReviewInput,
        responses={200: OpenApiTypes.OBJECT, 403: None, 404: None},
    )
    def post(self, request: Request, pk: int) -> Response:
        values = _validated(request, VEXReviewInput)
        actor_id = _actor_id(request)
        try:
            statement = review_vex_statement(actor_id=actor_id, statement_id=pk, **values)
        except (DjangoPermissionDenied, PermissionError):
            raise PermissionDenied("VEX statement review is not authorized.") from None
        except ObjectDoesNotExist:
            raise NotFound("VEX statement not found.") from None
        return Response(vex_statement_result(statement))


@method_decorator(never_cache, name="dispatch")
class VEXExportAPIView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(
        request=VEXExportInput,
        responses={200: OpenApiTypes.BINARY, 400: None, 403: None, 404: None},
    )
    def post(self, request: Request) -> HttpResponse:
        values = _validated(request, VEXExportInput)
        actor_id = _actor_id(request)
        try:
            content, checksum = export_vex_document(
                actor_id=actor_id,
                project_id=values["project_id"],
                project_version_id=values["version_id"],
                statement_ids=values["statement_ids"],
                profile=values["profile"],
                spec_version=values["spec_version"],
                channel=VEXDocument.Channel.API,
            )
        except (DjangoPermissionDenied, PermissionError):
            raise PermissionDenied("VEX/VDR export is not authorized.") from None
        except DjangoValidationError as error:
            raise ValidationError(
                error.message_dict if hasattr(error, "message_dict") else error.messages
            ) from None
        except ObjectDoesNotExist:
            raise NotFound("Project version not found.") from None
        except VEXValidationError as error:
            raise ValidationError(str(error)) from None
        response = HttpResponse(content, content_type="application/vnd.cyclonedx+json")
        response["Content-Disposition"] = 'attachment; filename="ciclosec-vex-vdr.json"'
        response["X-Content-SHA256"] = checksum
        response["X-VEX-Signature"] = "unsigned"
        response["Cache-Control"] = "no-store"
        return response
