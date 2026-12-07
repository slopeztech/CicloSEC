"""Authenticated APIs for project-confidential private advisory records."""

from typing import Any

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema
from rest_framework import serializers, status
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets.models import Project
from ciclosec.common.permissions import ActiveAuthenticated
from ciclosec.intelligence import private_advisories
from ciclosec.intelligence.models import PrivateAdvisory, PrivateAdvisoryRevision


class PrivateAdvisoryQuery(serializers.Serializer[dict[str, Any]]):
    project_id = serializers.IntegerField(min_value=1)
    limit = serializers.IntegerField(min_value=1, max_value=100, default=50)
    offset = serializers.IntegerField(min_value=0, default=0)


class PrivateAdvisoryDetailQuery(serializers.Serializer[dict[str, Any]]):
    project_id = serializers.IntegerField(min_value=1)


class PrivateAdvisoryRevisionInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    title = serializers.CharField(max_length=512)
    description = serializers.CharField(max_length=12000, allow_blank=True, default="")
    severity = serializers.ChoiceField(choices=PrivateAdvisoryRevision.Severity.choices)
    ecosystem = serializers.CharField(max_length=128)
    package_name = serializers.CharField(max_length=512)
    package_purl = serializers.CharField(max_length=2048, allow_blank=True, default="")
    affected_versions = serializers.ListField(
        child=serializers.CharField(max_length=512),
        allow_empty=True,
        max_length=1000,
    )
    affected_scope_complete = serializers.BooleanField(default=False)
    fixed_version = serializers.CharField(max_length=512, allow_blank=True, default="")
    status = serializers.ChoiceField(
        choices=PrivateAdvisoryRevision.Status.choices,
        default=PrivateAdvisoryRevision.Status.DRAFT,
    )
    change_reason = serializers.CharField(min_length=8, max_length=2000)
    related_vulnerability_id = serializers.IntegerField(
        min_value=1,
        required=False,
        allow_null=True,
    )


class PrivateAdvisoryCreateInput(PrivateAdvisoryRevisionInput):
    project_id = serializers.IntegerField(min_value=1)
    advisory_id = serializers.RegexField(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class PrivateAdvisoryPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = serializers.ListField(child=serializers.DictField())


def _actor_id(request: Request) -> int:
    if request.user.pk is None:
        raise PermissionDenied("An active account is required.")
    return request.user.pk


def _api_validation(error: DjangoValidationError) -> ValidationError:
    detail = error.message_dict if hasattr(error, "message_dict") else error.messages
    return ValidationError(detail)


def _validated_revision_input(
    request: Request,
    serializer_class: type[PrivateAdvisoryRevisionInput],
) -> dict[str, Any]:
    serializer = serializer_class(data=request.data)
    serializer.is_valid(raise_exception=True)
    values = dict(serializer.validated_data)
    if values.pop("confirm") is not True:
        raise ValidationError({"confirm": "Explicit confirmation is required."})
    return values


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PrivateAdvisoryCollectionAPIView(APIView):
    permission_classes = [ActiveAuthenticated]
    parser_classes = [JSONParser]

    @extend_schema(parameters=[PrivateAdvisoryQuery], responses=PrivateAdvisoryPage)
    def get(self, request: Request) -> Response:
        query = PrivateAdvisoryQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = private_advisories.list_private_advisories(
                actor_id=_actor_id(request),
                **query.validated_data,
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except Project.DoesNotExist:
            raise NotFound("Project not found.") from None
        return Response(result)

    @extend_schema(
        request=PrivateAdvisoryCreateInput,
        responses={201: serializers.DictField(), 400: None, 403: None},
    )
    def post(self, request: Request) -> Response:
        try:
            result = private_advisories.create_private_advisory(
                actor_id=_actor_id(request),
                values=_validated_revision_input(request, PrivateAdvisoryCreateInput),
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(result, status=status.HTTP_201_CREATED)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PrivateAdvisoryDetailAPIView(APIView):
    permission_classes = [ActiveAuthenticated]
    parser_classes = [JSONParser]

    @extend_schema(parameters=[PrivateAdvisoryDetailQuery], responses=serializers.DictField())
    def get(self, request: Request, advisory_pk: int) -> Response:
        query = PrivateAdvisoryDetailQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = private_advisories.get_private_advisory(
                actor_id=_actor_id(request),
                advisory_pk=advisory_pk,
                project_id=query.validated_data["project_id"],
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except PrivateAdvisory.DoesNotExist:
            raise NotFound("Private advisory not found.") from None
        return Response(result)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PrivateAdvisoryRevisionAPIView(APIView):
    permission_classes = [ActiveAuthenticated]
    parser_classes = [JSONParser]

    @extend_schema(
        parameters=[PrivateAdvisoryDetailQuery],
        request=PrivateAdvisoryRevisionInput,
        responses={201: serializers.DictField(), 400: None, 403: None, 404: None},
    )
    def post(self, request: Request, advisory_pk: int) -> Response:
        query = PrivateAdvisoryDetailQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        try:
            result = private_advisories.create_private_advisory_revision(
                actor_id=_actor_id(request),
                advisory_pk=advisory_pk,
                project_id=query.validated_data["project_id"],
                values=_validated_revision_input(request, PrivateAdvisoryRevisionInput),
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except PrivateAdvisory.DoesNotExist:
            raise NotFound("Private advisory not found.") from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(result, status=status.HTTP_201_CREATED)
