"""Superuser-only account and group administration."""

from typing import Any

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_spectacular.utils import extend_schema, extend_schema_field
from rest_framework import serializers
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.common.api import ActiveSuperuser
from ciclosec.project import account_services as service


class StrictSerializer(serializers.Serializer[dict[str, Any]]):
    def to_internal_value(self, data: Any) -> dict[str, Any]:
        if isinstance(data, dict) and set(data) - set(self.fields):
            raise ValidationError({"detail": "Unsupported fields."})
        return dict(super().to_internal_value(data))


@extend_schema_field({"type": "boolean", "enum": [True]})
class ConfirmedBooleanField(serializers.BooleanField):
    pass


class Confirmation(StrictSerializer):
    confirm = ConfirmedBooleanField()


class AccountCreation(Confirmation):
    username = serializers.CharField(max_length=150)
    password1 = serializers.CharField(required=False, write_only=True, allow_blank=True)
    password2 = serializers.CharField(required=False, write_only=True, allow_blank=True)
    usable_password = serializers.BooleanField(required=False, default=True)


class AccountUpdate(Confirmation):
    username = serializers.CharField(max_length=150, required=False)
    first_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    last_name = serializers.CharField(max_length=150, required=False, allow_blank=True)
    email = serializers.EmailField(required=False, allow_blank=True)
    is_staff = serializers.BooleanField(required=False)
    is_superuser = serializers.BooleanField(required=False)
    is_active = serializers.BooleanField(required=False)
    last_login = serializers.DateTimeField(required=False, allow_null=True)
    date_joined = serializers.DateTimeField(required=False)
    groups = serializers.ListField(child=serializers.IntegerField(min_value=1), required=False)
    user_permissions = serializers.ListField(
        child=serializers.IntegerField(min_value=1), required=False
    )


class PasswordChange(Confirmation):
    password1 = serializers.CharField(required=False, write_only=True, allow_blank=True)
    password2 = serializers.CharField(required=False, write_only=True, allow_blank=True)
    usable_password = serializers.BooleanField(required=False, default=True)


class GroupUpdate(Confirmation):
    name = serializers.CharField(max_length=150, required=False)
    permissions = serializers.ListField(child=serializers.IntegerField(min_value=1), required=False)


class AccountResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    username = serializers.CharField()
    first_name = serializers.CharField(allow_blank=True)
    last_name = serializers.CharField(allow_blank=True)
    email = serializers.EmailField(allow_blank=True)
    is_staff = serializers.BooleanField()
    is_superuser = serializers.BooleanField()
    is_active = serializers.BooleanField()
    has_usable_password = serializers.BooleanField()
    last_login = serializers.DateTimeField(allow_null=True)
    date_joined = serializers.DateTimeField()
    groups = serializers.ListField(child=serializers.IntegerField())
    user_permissions = serializers.ListField(child=serializers.IntegerField())


class GroupResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    name = serializers.CharField()
    permissions = serializers.ListField(child=serializers.IntegerField())


class PermissionResult(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    name = serializers.CharField()
    codename = serializers.CharField()
    content_type__app_label = serializers.CharField()
    content_type__model = serializers.CharField()


class PageQuery(serializers.Serializer[dict[str, Any]]):
    limit = serializers.IntegerField(min_value=1, max_value=100, default=50)
    offset = serializers.IntegerField(min_value=0, default=0)


class AccountPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = AccountResult(many=True)


class GroupPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = GroupResult(many=True)


class PermissionPage(serializers.Serializer[dict[str, Any]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = PermissionResult(many=True)


class AuditQuery(PageQuery):
    kind = serializers.ChoiceField(choices=["actions", "configuration", "reports", "intelligence"])


class AuditItem(serializers.Serializer[dict[str, Any]]):
    id = serializers.IntegerField()
    actor_id = serializers.IntegerField()
    created_at = serializers.DateTimeField()
    details = serializers.DictField()


class AuditPage(serializers.Serializer[dict[str, Any]]):
    kind = serializers.CharField()
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = AuditItem(many=True)


def _page(request: Request) -> dict[str, int]:
    serializer = PageQuery(data=request.query_params)
    serializer.is_valid(raise_exception=True)
    return dict(serializer.validated_data)


def _data(request: Request, serializer_class: type[StrictSerializer]) -> dict[str, Any]:
    if not isinstance(request.data, dict) or request.data.get("confirm") is not True:
        raise ValidationError({"confirm": "Explicit confirmation is required."})
    serializer = serializer_class(data=request.data)
    serializer.is_valid(raise_exception=True)
    return dict(serializer.validated_data)


def _actor_id(request: Request) -> int:
    actor_id = request.user.pk
    if actor_id is None:
        raise PermissionDenied("An active superuser is required.")
    return actor_id


@method_decorator(never_cache, name="dispatch")
class AdminAPIView(APIView):
    permission_classes = [ActiveSuperuser]


class AccountsView(AdminAPIView):
    @extend_schema(parameters=[PageQuery], responses={200: AccountPage, 403: None})
    def get(self, request: Request) -> Response:
        return Response(service.list_accounts(_actor_id(request), "API", **_page(request)))

    @extend_schema(request=AccountCreation, responses={201: AccountResult, 400: None, 403: None})
    def post(self, request: Request) -> Response:
        return Response(
            service.create_account(_actor_id(request), _data(request, AccountCreation), "API"),
            status=201,
        )


class AccountView(AdminAPIView):
    @extend_schema(
        operation_id="admin_account_retrieve", responses={200: AccountResult, 403: None, 404: None}
    )
    def get(self, request: Request, pk: int) -> Response:
        try:
            return Response(service.get_account(_actor_id(request), pk, "API"))
        except get_user_model().DoesNotExist:
            raise NotFound("Account not found.") from None

    @extend_schema(
        request=AccountUpdate, responses={200: AccountResult, 400: None, 403: None, 404: None}
    )
    def patch(self, request: Request, pk: int) -> Response:
        try:
            return Response(
                service.update_account(_actor_id(request), pk, _data(request, AccountUpdate), "API")
            )
        except get_user_model().DoesNotExist:
            raise NotFound("Account not found.") from None


class PasswordView(AdminAPIView):
    @extend_schema(
        request=PasswordChange, responses={200: AccountResult, 400: None, 403: None, 404: None}
    )
    def post(self, request: Request, pk: int) -> Response:
        try:
            return Response(
                service.change_password(
                    _actor_id(request), pk, _data(request, PasswordChange), "API"
                )
            )
        except get_user_model().DoesNotExist:
            raise NotFound("Account not found.") from None


class GroupsView(AdminAPIView):
    @extend_schema(parameters=[PageQuery], responses={200: GroupPage, 403: None})
    def get(self, request: Request) -> Response:
        return Response(service.list_groups(_actor_id(request), "API", **_page(request)))

    @extend_schema(request=GroupUpdate, responses={201: GroupResult, 400: None, 403: None})
    def post(self, request: Request) -> Response:
        return Response(
            service.save_group(_actor_id(request), _data(request, GroupUpdate), "API"), status=201
        )


class GroupView(AdminAPIView):
    @extend_schema(
        operation_id="admin_group_retrieve", responses={200: GroupResult, 403: None, 404: None}
    )
    def get(self, request: Request, pk: int) -> Response:
        try:
            return Response(service.get_group(_actor_id(request), pk, "API"))
        except Group.DoesNotExist:
            raise NotFound("Group not found.") from None

    @extend_schema(
        request=GroupUpdate, responses={200: GroupResult, 400: None, 403: None, 404: None}
    )
    def patch(self, request: Request, pk: int) -> Response:
        try:
            return Response(
                service.save_group(_actor_id(request), _data(request, GroupUpdate), "API", pk)
            )
        except Group.DoesNotExist:
            raise NotFound("Group not found.") from None

    @extend_schema(request=Confirmation, responses={204: None, 400: None, 403: None, 404: None})
    def delete(self, request: Request, pk: int) -> Response:
        try:
            service.delete_group(_actor_id(request), pk, _data(request, Confirmation), "API")
        except Group.DoesNotExist:
            raise NotFound("Group not found.") from None
        return Response(status=204)


class PermissionsView(AdminAPIView):
    @extend_schema(parameters=[PageQuery], responses={200: PermissionPage, 403: None})
    def get(self, request: Request) -> Response:
        return Response(service.list_permissions(_actor_id(request), "API", **_page(request)))


class AuditView(AdminAPIView):
    @extend_schema(parameters=[AuditQuery], responses={200: AuditPage, 400: None, 403: None})
    def get(self, request: Request) -> Response:
        query = AuditQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        return Response(service.list_audit(_actor_id(request), "API", **query.validated_data))
