"""Administrative read-only operational metrics."""

import logging

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import DatabaseError
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.common.config import ConfigurationError
from ciclosec.notifications.api import ActiveSuperuserPermission
from ciclosec.notifications.monitoring import collect_operational_metrics

logger = logging.getLogger(__name__)


@method_decorator(never_cache, name="dispatch")
class OperationalMetricsAPIView(APIView):
    permission_classes = [IsAuthenticated, ActiveSuperuserPermission]

    @extend_schema(responses={200: serializers.DictField(), 403: None, 503: None})
    def get(self, request: Request) -> Response:
        try:
            metrics = collect_operational_metrics()
        except (DatabaseError, ConfigurationError, DjangoValidationError):
            logger.exception("Operational metrics could not be collected.")
            return Response(
                {"detail": "Operational metrics are temporarily unavailable."},
                status=503,
            )
        return Response(metrics)
