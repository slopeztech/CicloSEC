"""Role checks for authenticated local operations."""

from typing import Any

from django.contrib.auth import get_user_model
from django.db.models import Q
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.request import Request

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
