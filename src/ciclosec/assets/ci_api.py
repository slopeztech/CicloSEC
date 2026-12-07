"""Superuser administration of project-scoped CI identities."""

import uuid
from typing import Any

from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets import ci_identities
from ciclosec.assets.models import CIIdentity, Project
from ciclosec.common.api import ActiveSuperuser
from ciclosec.project.account_api import Confirmation, PageQuery, _actor_id, _page


class CIIdentityInput(Confirmation):
    name = serializers.CharField(max_length=128)
    project_id = serializers.IntegerField(min_value=1)
    expires_at = serializers.DateTimeField()
    can_import_sbom = serializers.BooleanField()
    can_import_vex = serializers.BooleanField(required=False, default=False)
    can_export_sbom = serializers.BooleanField()
    can_evaluate_policy = serializers.BooleanField(required=False, default=False)
    can_execute_workflows = serializers.BooleanField(required=False, default=False)
    can_create_workflow_users = serializers.BooleanField(required=False, default=False)
    can_manage_workflow_users = serializers.BooleanField(required=False, default=False)
    can_manage_workflow_secrets = serializers.BooleanField(required=False, default=False)


class CIRotateInput(Confirmation):
    expires_at = serializers.DateTimeField()


class CIIdentityResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.UUIDField()
    name = serializers.CharField()
    project_id = serializers.IntegerField()
    expires_at = serializers.DateTimeField()
    revoked_at = serializers.DateTimeField(allow_null=True)
    can_import_sbom = serializers.BooleanField()
    can_import_vex = serializers.BooleanField()
    can_export_sbom = serializers.BooleanField()
    can_evaluate_policy = serializers.BooleanField()
    can_execute_workflows = serializers.BooleanField()
    can_create_workflow_users = serializers.BooleanField()
    can_manage_workflow_users = serializers.BooleanField()
    can_manage_workflow_secrets = serializers.BooleanField()
    created_at = serializers.DateTimeField()


class CISecretResult(CIIdentityResult):
    token = serializers.CharField()


class CIIdentityPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = CIIdentityResult(many=True)


def _validated(serializer: Confirmation) -> dict[str, Any]:
    if (
        not isinstance(serializer.initial_data, dict)
        or serializer.initial_data.get("confirm") is not True
    ):
        raise ValidationError({"confirm": "Explicit confirmation is required."})
    serializer.is_valid(raise_exception=True)
    data = dict(serializer.validated_data)
    data.pop("confirm")
    return data


def _result(identity: CIIdentity) -> dict[str, Any]:
    return {
        "id": identity.pk,
        "name": identity.name,
        "project_id": identity.project_id,
        "expires_at": identity.expires_at,
        "revoked_at": identity.revoked_at,
        "can_import_sbom": identity.can_import_sbom,
        "can_import_vex": identity.can_import_vex,
        "can_export_sbom": identity.can_export_sbom,
        "can_evaluate_policy": identity.can_evaluate_policy,
        "can_execute_workflows": identity.can_execute_workflows,
        "can_create_workflow_users": identity.can_create_workflow_users,
        "can_manage_workflow_users": identity.can_manage_workflow_users,
        "can_manage_workflow_secrets": identity.can_manage_workflow_secrets,
        "created_at": identity.created_at,
    }


def _invalid(error: DjangoValidationError) -> ValidationError:
    return ValidationError(error.message_dict if hasattr(error, "message_dict") else error.messages)


@method_decorator(never_cache, name="dispatch")
class CIIdentitiesView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(parameters=[PageQuery], responses=CIIdentityPage)
    def get(self, request: Request) -> Response:
        page = _page(request)
        identities = CIIdentity.objects.all()
        return Response(
            {
                "total": identities.count(),
                **page,
                "items": [
                    _result(identity)
                    for identity in identities[page["offset"] : page["offset"] + page["limit"]]
                ],
            }
        )

    @extend_schema(request=CIIdentityInput, responses={201: CISecretResult})
    def post(self, request: Request) -> Response:
        data = _validated(CIIdentityInput(data=request.data))
        try:
            identity, token = ci_identities.create_ci_identity(actor_id=_actor_id(request), **data)
        except DjangoValidationError as error:
            raise _invalid(error) from None
        except Project.DoesNotExist:
            raise NotFound("Project not found.") from None
        return Response({**_result(identity), "token": token}, status=201)


@method_decorator(never_cache, name="dispatch")
class CIIdentityRotateView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=CIRotateInput, responses=CISecretResult)
    def post(self, request: Request, identity_id: uuid.UUID) -> Response:
        data = _validated(CIRotateInput(data=request.data))
        try:
            token = ci_identities.rotate_ci_identity(
                actor_id=_actor_id(request), identity_id=identity_id, **data
            )
            identity = CIIdentity.objects.get(pk=identity_id)
        except DjangoValidationError as error:
            raise _invalid(error) from None
        except CIIdentity.DoesNotExist:
            raise NotFound("CI identity not found.") from None
        return Response({**_result(identity), "token": token})


@method_decorator(never_cache, name="dispatch")
class CIIdentityRevokeView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=Confirmation, responses={204: None})
    def post(self, request: Request, identity_id: uuid.UUID) -> Response:
        _validated(Confirmation(data=request.data))
        try:
            ci_identities.revoke_ci_identity(actor_id=_actor_id(request), identity_id=identity_id)
        except CIIdentity.DoesNotExist:
            raise NotFound("CI identity not found.") from None
        return Response(status=204)
