"""Administrative access to the existing audited configuration service."""

import logging

from django.conf import settings
from django.contrib.auth.models import AbstractBaseUser
from django.core.exceptions import PermissionDenied
from django.db import DatabaseError
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import serializers
from rest_framework.permissions import BasePermission
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.common.config import ConfigurationError
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import (
    EDITABLE_OPTIONS,
    ConfigurationConflict,
    configuration_snapshot,
    configuration_values,
    update_configuration,
)

logger = logging.getLogger(__name__)


class ActiveSuperuser(BasePermission):
    def has_permission(self, request: Request, view: object) -> bool:
        user = request.user
        return bool(user.is_authenticated and user.is_active and user.is_superuser)


class ConfigurationUpdateSerializer(serializers.Serializer[dict[str, object]]):
    revision = serializers.IntegerField(min_value=0)
    changes = serializers.DictField(child=serializers.JSONField(), allow_empty=False)
    confirm = serializers.BooleanField()


@method_decorator(never_cache, name="dispatch")
class ConfigurationAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(
        responses=inline_serializer(
            name="ConfigurationSnapshot",
            fields={
                "revision": serializers.IntegerField(),
                "options": serializers.DictField(child=serializers.JSONField()),
            },
        )
    )
    def get(self, request: Request) -> Response:
        try:
            revision, config = configuration_snapshot(settings.CICLOSEC_CONFIG)
            return Response({"revision": revision, "options": configuration_values(config)})
        except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
            logger.error("Configuration storage or its contents are unavailable.")
            return Response({"detail": "Configuration is unavailable."}, status=503)

    @extend_schema(
        request=ConfigurationUpdateSerializer,
        responses={
            200: inline_serializer(
                name="ConfigurationUpdateResult",
                fields={"revision": serializers.IntegerField()},
            ),
            400: None,
            403: None,
            409: None,
            503: None,
        },
    )
    def post(self, request: Request) -> Response:
        if not isinstance(request.user, AbstractBaseUser):
            raise PermissionDenied("An active superuser is required.")
        serializer = ConfigurationUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        changes = data["changes"]
        if not set(changes).issubset(EDITABLE_OPTIONS):
            return Response({"detail": "Configuration contains a non-editable field."}, status=400)
        try:
            revision = update_configuration(
                actor=request.user,
                changes=changes,
                expected_revision=data["revision"],
                confirm=data["confirm"],
                base=settings.CICLOSEC_CONFIG,
            )
        except ConfigurationConflict:
            return Response({"detail": "Configuration changed; reload and try again."}, status=409)
        except ConfigurationError:
            return Response({"detail": "Invalid configuration value."}, status=400)
        except (DatabaseError, ConfigurationState.DoesNotExist):
            logger.error("Configuration storage is unavailable or missing its state.")
            return Response({"detail": "Configuration is unavailable."}, status=503)
        return Response({"revision": revision})
