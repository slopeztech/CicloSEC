"""Administrative policy APIs, project-scoped evaluation, and CI gates."""

import re
from typing import Any

from django.contrib.auth import get_user_model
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
from django.db.models import Prefetch, Q
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets import ci_identities
from ciclosec.assets.access import require_asset_permission, visible_assets
from ciclosec.assets.models import Asset
from ciclosec.common.api import ActiveSuperuser
from ciclosec.common.permissions import ActiveAuthenticated
from ciclosec.findings import policies
from ciclosec.findings.models import (
    FindingDecision,
    PolicyViolationReviewEvent,
    SecurityPolicy,
    SecurityPolicyEvaluation,
    SecurityPolicyException,
    SecurityPolicyVersion,
    SecurityPolicyViolation,
)
from ciclosec.findings.services import FindingDecisionError, review_policy_violation
from ciclosec.scans.models import ScanRun

_TOKEN = re.compile(r"^Bearer ([^\s]{1,256})$")


def _api_validation(error: DjangoValidationError) -> ValidationError:
    detail = error.message_dict if hasattr(error, "message_dict") else error.messages
    return ValidationError(detail)


def _actor_id(request: Request) -> int:
    actor_id = request.user.pk
    if actor_id is None:
        raise PermissionDenied("An active account is required.")
    return actor_id


class PolicyInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    name = serializers.CharField(max_length=128)
    scope = serializers.ChoiceField(choices=SecurityPolicy.Scope.choices)
    project_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    tag_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    rules = serializers.JSONField()


class PolicyVersionInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    rules = serializers.JSONField()


class PolicyEnableInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    enabled = serializers.BooleanField()


class PolicyReevaluationInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    after_scan_run_id = serializers.IntegerField(min_value=0, default=0)
    limit = serializers.IntegerField(min_value=1, max_value=100, default=50)


class PolicyEvaluationInput(serializers.Serializer[dict[str, Any]]):
    asset_id = serializers.IntegerField(min_value=1)
    scan_run_id = serializers.IntegerField(min_value=1)


class CIPolicyEvaluationInput(serializers.Serializer[dict[str, Any]]):
    asset_id = serializers.IntegerField(min_value=1)
    scan_run_id = serializers.IntegerField(min_value=1)
    fail_on = serializers.ListField(
        child=serializers.ChoiceField(choices=SecurityPolicyEvaluation.Outcome.choices),
        allow_empty=False,
        max_length=4,
    )

    def validate_fail_on(self, values: list[str]) -> list[str]:
        if len(set(values)) != len(values):
            raise serializers.ValidationError("fail_on values must be unique.")
        return values


class PolicyExceptionInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    policy_version_id = serializers.IntegerField(min_value=1)
    rule_id = serializers.RegexField(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
    scope = serializers.ChoiceField(choices=SecurityPolicyException.Scope.choices)
    reason = serializers.CharField(min_length=8, max_length=2000)
    expires_at = serializers.DateTimeField()
    project_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    asset_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    component_purl = serializers.CharField(max_length=2048, required=False, allow_blank=True)


class PolicyPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    items = serializers.ListField(child=serializers.DictField())


class PolicyViolationReviewInput(serializers.Serializer[dict[str, Any]]):
    confirm = serializers.BooleanField()
    status = serializers.ChoiceField(choices=FindingDecision.Status.choices)
    reason = serializers.CharField(min_length=1, max_length=4000)
    justification_type = serializers.ChoiceField(
        choices=FindingDecision.JustificationType.choices,
        default=FindingDecision.JustificationType.OTHER,
    )
    comment = serializers.CharField(max_length=4000, allow_blank=True, required=False)
    assignee_id = serializers.IntegerField(min_value=1, required=False, allow_null=True)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)


def _policy_violation_record(violation: SecurityPolicyViolation) -> dict[str, Any]:
    review = getattr(violation, "review", None)
    review_events: list[PolicyViolationReviewEvent] = getattr(
        violation, "recent_review_events", []
    )
    return {
        "id": violation.pk,
        "evaluation_id": violation.evaluation_id,
        "asset_id": violation.evaluation.asset_id,
        "policy_id": violation.evaluation.policy_version.policy_id,
        "policy_name": violation.evaluation.policy_version.policy.name,
        "policy_version": violation.evaluation.policy_version.version,
        "scan_run_id": violation.evaluation.scan_run_id,
        "rule_id": violation.rule_id,
        "outcome": violation.outcome,
        "state": violation.state,
        "evidence": violation.evidence,
        "review": (
            {
                "status": review.status,
                "effective_status": review.effective_status,
                "justification_type": review.justification_type,
                "reason": review.reason,
                "comment": review.comment,
                "assignee_id": review.assignee_id,
                "decided_by_id": review.decided_by_id,
                "expires_at": review.expires_at,
                "is_expired": review.is_expired,
                "updated_at": review.updated_at,
            }
            if review is not None else None
        ),
        "review_events": [
            {
                "event_type": event.event_type,
                "status": event.status,
                "justification_type": event.justification_type,
                "reason": event.reason,
                "comment": event.comment,
                "assignee_id": event.assignee_id,
                "actor_id": event.actor_id,
                "expires_at": event.expires_at,
                "created_at": event.created_at,
            }
            for event in review_events
        ],
    }


def _policy_record(policy: SecurityPolicy) -> dict[str, Any]:
    versions = list(policy.versions.order_by("-version").values("id", "version", "created_at"))
    return {
        "id": policy.pk,
        "name": policy.name,
        "scope": policy.scope,
        "project_id": policy.project_id,
        "tag_id": policy.tag_id,
        "enabled": policy.enabled,
        "versions": versions,
    }


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyCollectionAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(responses=PolicyPage)
    def get(self, request: Request) -> Response:
        queryset = SecurityPolicy.objects.prefetch_related("versions").order_by("id")
        return Response({
            "total": queryset.count(),
            "items": [_policy_record(item) for item in queryset],
        })

    @extend_schema(request=PolicyInput, responses={201: serializers.DictField()})
    def post(self, request: Request) -> Response:
        serializer = PolicyInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if data.pop("confirm") is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            policy, version = policies.create_policy(
                actor_id=_actor_id(request),
                **data,
            )
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        except ObjectDoesNotExist:
            raise NotFound("Project or tag not found.") from None
        except ValueError as error:
            raise ValidationError({"detail": str(error)}) from None
        return Response(
            {**_policy_record(policy), "current_version": version.version, "rules": version.rules},
            status=201,
        )


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyVersionAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=PolicyVersionInput, responses={201: serializers.DictField()})
    def post(self, request: Request, policy_id: int) -> Response:
        serializer = PolicyVersionInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        if serializer.validated_data["confirm"] is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            version = policies.create_policy_version(
                actor_id=_actor_id(request),
                policy_id=policy_id,
                rules=serializer.validated_data["rules"],
            )
        except SecurityPolicy.DoesNotExist:
            raise NotFound("Policy not found.") from None
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(
            {"id": version.pk, "policy_id": version.policy_id, "version": version.version,
             "rules": version.rules, "created_at": version.created_at},
            status=201,
        )


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyEnableAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=PolicyEnableInput, responses=serializers.DictField())
    def post(self, request: Request, policy_id: int) -> Response:
        serializer = PolicyEnableInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        if serializer.validated_data["confirm"] is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            policy = policies.set_policy_enabled(
                actor_id=_actor_id(request),
                policy_id=policy_id,
                enabled=serializer.validated_data["enabled"],
            )
        except SecurityPolicy.DoesNotExist:
            raise NotFound("Policy not found.") from None
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        return Response(_policy_record(policy))


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyReevaluationAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=PolicyReevaluationInput, responses=serializers.DictField())
    def post(self, request: Request, policy_id: int) -> Response:
        serializer = PolicyReevaluationInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if data.pop("confirm") is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            result = policies.reevaluate_policy_batch(
                actor_id=_actor_id(request),
                policy_id=policy_id,
                **data,
            )
        except SecurityPolicy.DoesNotExist:
            raise NotFound("Policy not found.") from None
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response(result)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyEvaluationAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(request=PolicyEvaluationInput, responses=serializers.DictField())
    def post(self, request: Request) -> Response:
        serializer = PolicyEvaluationInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        try:
            result = policies.evaluate_scan_policies(
                asset_id=data["asset_id"],
                scan_run_id=data["scan_run_id"],
                actor_id=_actor_id(request),
                permission="operate",
            )
        except (Asset.DoesNotExist, ScanRun.DoesNotExist):
            raise NotFound("Asset or scan run not found.") from None
        except (PermissionError, DjangoPermissionDenied):
            raise PermissionDenied("Project operation is not authorized.") from None
        return Response(result)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyEvaluationListAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    def get(self, request: Request) -> Response:
        raw_asset_id = request.query_params.get("asset_id")
        if raw_asset_id is None or not raw_asset_id.isdecimal():
            raise ValidationError({"asset_id": "Provide a positive asset_id."})
        asset_id = int(raw_asset_id)
        try:
            require_asset_permission(_actor_id(request), asset_id, "read")
        except (Asset.DoesNotExist, PermissionError, DjangoPermissionDenied):
            raise NotFound("Asset not found.") from None
        queryset = SecurityPolicyEvaluation.objects.filter(asset_id=asset_id).select_related(
            "policy_version__policy", "scan_run"
        ).order_by("-created_at", "-pk")
        return Response({
            "total": queryset.count(),
            "items": [policies.serialize_evaluation(item) for item in queryset[:100]],
        })


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyViolationListAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    def get(self, request: Request) -> Response:
        actor_id = _actor_id(request)
        queryset = SecurityPolicyViolation.objects.filter(
            evaluation__asset_id__in=visible_assets(actor_id).values("pk")
        ).select_related(
            "evaluation__asset",
            "evaluation__policy_version__policy",
            "evaluation__scan_run",
            "review__assignee",
            "review__decided_by",
        ).prefetch_related(
            Prefetch(
                "review_events",
                queryset=PolicyViolationReviewEvent.objects.select_related(
                    "actor", "assignee"
                ).order_by("-created_at", "-pk")[:20],
                to_attr="recent_review_events",
            )
        ).order_by("-evaluation__created_at", "rule_id", "-pk")
        raw_asset_id = request.query_params.get("asset_id")
        if raw_asset_id:
            if not raw_asset_id.isdecimal() or int(raw_asset_id) < 1:
                raise ValidationError({"asset_id": "Provide a positive asset_id."})
            queryset = queryset.filter(evaluation__asset_id=int(raw_asset_id))
        for param, field, choices in (
            ("outcome", "outcome", SecurityPolicyViolation.Outcome.values),
            ("state", "state", SecurityPolicyViolation.State.values),
        ):
            value = request.query_params.get(param)
            if value:
                if value not in choices:
                    raise ValidationError({param: "Unsupported filter value."})
                queryset = queryset.filter(**{field: value})
        review_status = request.query_params.get("review_status")
        if review_status:
            if review_status not in [*FindingDecision.Status.values, "unreviewed", "expired"]:
                raise ValidationError({"review_status": "Unsupported review status."})
            if review_status == "unreviewed":
                queryset = queryset.filter(review__isnull=True)
            elif review_status == "expired":
                queryset = queryset.filter(review__expires_at__lte=timezone.now())
            else:
                queryset = queryset.filter(review__status=review_status).filter(
                    Q(review__expires_at__isnull=True)
                    | Q(review__expires_at__gt=timezone.now())
                )
        limit = _bounded_query_int(request, "limit", default=50, minimum=1, maximum=100)
        offset = _bounded_query_int(request, "offset", default=0, minimum=0, maximum=100000)
        return Response({
            "total": queryset.count(),
            "limit": limit,
            "offset": offset,
            "items": [
                _policy_violation_record(item)
                for item in queryset[offset:offset + limit]
            ],
        })


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyViolationReviewAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(request=PolicyViolationReviewInput, responses=serializers.DictField())
    def post(self, request: Request, violation_id: int) -> Response:
        serializer = PolicyViolationReviewInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if data.pop("confirm") is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        actor_id = _actor_id(request)
        try:
            violation = SecurityPolicyViolation.objects.select_related(
                "evaluation__asset"
            ).get(
                pk=violation_id,
                evaluation__asset_id__in=visible_assets(actor_id).values("pk"),
            )
        except SecurityPolicyViolation.DoesNotExist:
            raise NotFound("Policy violation not found.") from None
        try:
            require_asset_permission(actor_id, violation.evaluation.asset_id, "operate")
        except (Asset.DoesNotExist, PermissionError, DjangoPermissionDenied):
            raise PermissionDenied("Project operation is not authorized.") from None
        assignee_id = data.pop("assignee_id", None)
        assignee = None
        if assignee_id is not None:
            assignee = get_user_model().objects.filter(
                pk=assignee_id, is_active=True
            ).first()
            if assignee is None:
                raise ValidationError({"assignee_id": "Assignee is not valid."})
        try:
            review_policy_violation(
                violation_id=violation.pk,
                actor=request.user,
                assignee=assignee,
                **data,
            )
        except FindingDecisionError as error:
            raise ValidationError({"detail": str(error)}) from None
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        violation = SecurityPolicyViolation.objects.select_related(
            "evaluation__asset",
            "evaluation__policy_version__policy",
            "evaluation__scan_run",
            "review__assignee",
            "review__decided_by",
        ).prefetch_related(
            Prefetch(
                "review_events",
                queryset=PolicyViolationReviewEvent.objects.select_related(
                    "actor", "assignee"
                ).order_by("-created_at", "-pk")[:20],
                to_attr="recent_review_events",
            )
        ).get(pk=violation.pk)
        return Response(_policy_violation_record(violation))


def _bounded_query_int(
    request: Request,
    name: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    raw = request.query_params.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValidationError({name: "Provide an integer."}) from None
    if not minimum <= value <= maximum:
        raise ValidationError({name: f"Value must be between {minimum} and {maximum}."})
    return value


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyExceptionAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=PolicyExceptionInput, responses={201: serializers.DictField()})
    def post(self, request: Request) -> Response:
        serializer = PolicyExceptionInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        if data.pop("confirm") is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            exception = policies.create_policy_exception(
                actor_id=_actor_id(request), **data
            )
        except (SecurityPolicyVersion.DoesNotExist, Asset.DoesNotExist):
            raise NotFound("Policy version or asset not found.") from None
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        except DjangoValidationError as error:
            raise _api_validation(error) from None
        return Response({
            "id": exception.pk,
            "policy_version_id": exception.policy_version_id,
            "rule_id": exception.rule_id,
            "scope": exception.scope,
            "project_id": exception.project_id,
            "asset_id": exception.asset_id,
            "component_purl": exception.component_purl,
            "reason": exception.reason,
            "expires_at": exception.expires_at,
            "revoked_at": exception.revoked_at,
        }, status=201)


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class PolicyExceptionRevokeAPIView(APIView):
    permission_classes = [ActiveSuperuser]

    @extend_schema(request=serializers.DictField(), responses=serializers.DictField())
    def post(self, request: Request, exception_id: int) -> Response:
        if not isinstance(request.data, dict) or request.data.get("confirm") is not True:
            raise ValidationError({"confirm": "Explicit confirmation is required."})
        try:
            exception = policies.revoke_policy_exception(
                actor_id=_actor_id(request),
                exception_id=exception_id,
            )
        except SecurityPolicyException.DoesNotExist:
            raise NotFound("Policy exception not found.") from None
        except DjangoPermissionDenied as error:
            raise PermissionDenied(str(error)) from None
        return Response({"id": exception.pk, "revoked_at": exception.revoked_at})


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class CIPolicyEvaluationAPIView(APIView):
    authentication_classes: list[type] = []
    permission_classes: list[type] = []

    @extend_schema(request=CIPolicyEvaluationInput, responses=serializers.DictField())
    def post(self, request: Request, project_id: int) -> Response:
        serializer = CIPolicyEvaluationInput(data=request.data)
        serializer.is_valid(raise_exception=True)
        token = _TOKEN.fullmatch(request.headers.get("Authorization", ""))
        if token is None:
            raise PermissionDenied("A valid policy-evaluation CI credential is required.")
        data = serializer.validated_data
        try:
            ci_identities.authenticate_ci_identity(
                token.group(1), project_id, "evaluate_policy"
            )
            asset = Asset.objects.select_for_update().get(
                pk=data["asset_id"], project_id=project_id
            )
            result = policies.evaluate_scan_policies(
                asset_id=asset.pk,
                scan_run_id=data["scan_run_id"],
                permission="read",
            )
        except (Asset.DoesNotExist, ScanRun.DoesNotExist):
            raise NotFound("Project asset or scan run not found.") from None
        except (DjangoPermissionDenied, PermissionError):
            raise PermissionDenied(
                "CI credential is not authorized for policy evaluation."
            ) from None
        failed = result["outcome"] in data["fail_on"]
        return Response({
            **result,
            "fail_on": data["fail_on"],
            "compliance_failed": failed,
            "technical_error": None,
            "exit_code": 1 if failed else 0,
        })
