"""Role checks for authenticated local operations."""

import builtins
from typing import Any, Literal

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db import transaction
from django.db.models import Q
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.request import Request

from ciclosec.assets.access import (
    project_isolation_enabled,
    require_asset_permission,
)
from ciclosec.assets.models import Asset

OPERATOR_REVOKED = "operator_permission_revoked"


class ActiveAuthenticated(BasePermission):
    """Allow only authenticated, active users."""

    def has_permission(self, request: Request, view: Any) -> bool:
        return bool(request.user.is_authenticated and request.user.is_active)


def lock_active_operator(actor: Any) -> None:
    """Revalidate and lock an operator inside the caller's transaction."""
    if actor.pk is None or not (
        get_user_model()
        .objects.select_for_update()
        .filter(Q(is_staff=True) | Q(is_superuser=True), pk=actor.pk, is_active=True)
        .exists()
    ):
        raise PermissionDenied(
            {"detail": "An active operator is required.", "code": OPERATOR_REVOKED}
        )


def lock_project_operator(actor: Any, asset_id: int, *, lock_asset: bool = True) -> None:
    """Revalidate either a legacy operator or an explicitly granted project operator."""
    if actor.pk is None:
        raise PermissionDenied(
            {"detail": "An active operator is required.", "code": OPERATOR_REVOKED}
        )
    try:
        require_asset_permission(actor.pk, asset_id, "operate", lock_asset=lock_asset)
    except builtins.PermissionError:
        raise PermissionDenied(
            {"detail": "Project operator authorization was revoked.", "code": OPERATOR_REVOKED}
        ) from None
    if not project_isolation_enabled():
        lock_active_operator(actor)


class ActiveOperator(BasePermission):
    """Allow active operators and superusers."""

    def has_permission(self, request: Request, view: Any) -> bool:
        user = request.user
        return bool(
            user.is_authenticated and user.is_active and (user.is_staff or user.is_superuser)
        )


class OperatorOrReadOnly(BasePermission):
    """Allow active readers to view resources and active operators to change them."""

    def has_permission(self, request: Request, view: Any) -> bool:
        user = request.user
        if not user.is_authenticated or not user.is_active:
            return False
        return bool(request.method in SAFE_METHODS or user.is_staff or user.is_superuser)


class OperatorOrReadOnlySuperuserDelete(OperatorOrReadOnly):
    """Reserve resource deletion for active superusers."""

    def has_permission(self, request: Request, view: Any) -> bool:
        if request.method == "DELETE":
            user = request.user
            return bool(user.is_authenticated and user.is_active and user.is_superuser)
        return super().has_permission(request, view)


class ProjectOperatorOrReadOnly(OperatorOrReadOnlySuperuserDelete):
    """Apply group project grants to object access when project isolation is enabled."""

    def has_permission(self, request: Request, view: Any) -> bool:
        user = request.user
        if not user.is_authenticated or not user.is_active:
            return False
        if request.method in SAFE_METHODS or request.method == "DELETE":
            return request.method != "DELETE" or user.is_superuser
        return bool(
            user.is_staff or user.is_superuser or project_isolation_enabled()
        )

    def has_object_permission(self, request: Request, view: Any, obj: Any) -> bool:
        asset = obj if isinstance(obj, Asset) else getattr(obj, "asset", None)
        actor_id = request.user.pk
        if asset is None or actor_id is None:
            return False
        permission: Literal["read", "operate"] = (
            "read" if request.method in SAFE_METHODS else "operate"
        )
        try:
            with transaction.atomic():
                require_asset_permission(actor_id, asset.pk, permission)
        except builtins.PermissionError as error:
            if permission == "operate" and str(error) == "An active account is required.":
                raise PermissionDenied({
                    "detail": "An active operator is required.",
                    "code": OPERATOR_REVOKED,
                }) from None
            return False
        except (DjangoPermissionDenied, PermissionDenied, Asset.DoesNotExist):
            return False
        return True
