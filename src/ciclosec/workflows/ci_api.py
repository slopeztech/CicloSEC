"""CI endpoints for version-approved workflow execution and report retrieval."""

from typing import Any

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.http import HttpResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, NotFound, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response

from ciclosec.inventory.ci_api import _AUTH_HEADER, CIApiView, _authorize, _token
from ciclosec.workflows.ci import WorkflowKeyConflict, create_ci_run
from ciclosec.workflows.models import Workflow, WorkflowReportArtifact, WorkflowRun
from ciclosec.workflows.report_actions import get_workflow_report
from ciclosec.workflows.secret_actions import WorkflowSecretError


class CIWorkflowInput(serializers.Serializer[dict[str, Any]]):
    alias = serializers.CharField(max_length=64)
    idempotency_key = serializers.CharField(max_length=128)
    confirm = serializers.BooleanField()
    secret_values = serializers.DictField(
        child=serializers.CharField(allow_blank=False, trim_whitespace=False),
        required=False,
        default=dict,
    )


class CIWorkflowStep(serializers.Serializer[dict[str, Any]]):
    step_id = serializers.CharField()
    status = serializers.CharField()
    attempts = serializers.IntegerField()


class CIWorkflowResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    alias = serializers.CharField()
    version = serializers.IntegerField()
    status = serializers.CharField()
    steps = CIWorkflowStep(many=True)


def _result(run: WorkflowRun) -> dict[str, object]:
    return {
        "id": run.pk,
        "alias": run.version.workflow.alias,
        "version": run.version.number,
        "status": run.status,
        "steps": list(run.steps.order_by("pk").values("step_id", "status", "attempts")),
    }


class CIWorkflowRunsView(CIApiView):
    @extend_schema(
        parameters=[_AUTH_HEADER], request=CIWorkflowInput, responses={202: CIWorkflowResult}
    )
    def post(self, request: Request, project_id: int) -> Response:
        token = _token(request)
        with transaction.atomic():
            _authorize(token, project_id, "execute_workflow")
        if (
            not isinstance(request.data, dict)
            or set(request.data) - {"alias", "idempotency_key", "confirm", "secret_values"}
            or not {"alias", "idempotency_key", "confirm"} <= set(request.data)
            or request.data.get("confirm") is not True
        ):
            raise ValidationError("Alias, idempotency key and explicit confirmation are required.")
        serializer = CIWorkflowInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        values = serializer.validated_data
        try:
            run = create_ci_run(
                token=token,
                project_id=project_id,
                alias=values["alias"],
                idempotency_key=values["idempotency_key"],
                secret_values=values["secret_values"],
            )
        except DjangoPermissionDenied:
            raise AuthenticationFailed(
                "Invalid or unauthorized CI credential or approval."
            ) from None
        except Workflow.DoesNotExist:
            raise NotFound("Workflow not found.") from None
        except DjangoValidationError:
            raise ValidationError("Invalid workflow request or scope.") from None
        except WorkflowSecretError:
            raise ValidationError("Secret input transport is unavailable.") from None
        except WorkflowKeyConflict:
            return Response({"detail": "Idempotency key conflict."}, status=409)
        return Response(_result(run), status=202)


def _ci_run(request: Request, project_id: int, run_id: int) -> WorkflowRun:
    identity = _authorize(_token(request), project_id, "execute_workflow")
    run = (
        WorkflowRun.objects.select_related("version__workflow")
        .filter(
            pk=run_id,
            channel=WorkflowRun.Channel.CI,
            ci_identity=identity,
            ci_credential_revision=identity.credential_revision,
            version__workflow__project_id=project_id,
        )
        .first()
    )
    if run is None:
        raise NotFound("Workflow run not found.")
    return run


class CIWorkflowRunView(CIApiView):
    @extend_schema(parameters=[_AUTH_HEADER], responses=CIWorkflowResult)
    def get(self, request: Request, project_id: int, run_id: int) -> Response:
        with transaction.atomic():
            return Response(_result(_ci_run(request, project_id, run_id)))


class CIWorkflowReportView(CIApiView):
    @extend_schema(parameters=[_AUTH_HEADER], responses={200: OpenApiTypes.BINARY, 404: None})
    def get(self, request: Request, project_id: int, run_id: int, step_id: str) -> HttpResponse:
        with transaction.atomic():
            run = _ci_run(request, project_id, run_id)
            if run.ci_identity_id is None:
                raise AuthenticationFailed("The CI workflow identity is invalid.")
            try:
                report = get_workflow_report(
                    actor_id=run.requested_by_id,
                    run_id=run.pk,
                    step_id=step_id,
                    ci_identity_id=run.ci_identity_id,
                )
            except DjangoPermissionDenied:
                raise AuthenticationFailed("The CI workflow approval is no longer valid.") from None
            except (WorkflowReportArtifact.DoesNotExist, DjangoValidationError):
                raise NotFound("Workflow report not found or expired.") from None
        response = HttpResponse(report.content, content_type=report.content_type)
        response["Content-Disposition"] = (
            f'attachment; filename="workflow-{run_id}.{report.extension}"'
        )
        response["X-Content-Type-Options"] = "nosniff"
        return response
