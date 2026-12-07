"""Restricted Django admin for local account administration."""

import json
from typing import Any

from django import forms
from django.contrib import admin
from django.contrib.admin import AdminSite
from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import GroupAdmin, UserAdmin
from django.contrib.auth.forms import (
    AdminPasswordChangeForm,
    AdminUserCreationForm,
    AuthenticationForm,
    UserChangeForm,
)
from django.contrib.auth.models import Group, User
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q, QuerySet
from django.http import HttpRequest, HttpResponse, HttpResponseBadRequest

from ciclosec.assets.services import (
    ASSET_DELETION_AUDIT_MESSAGE,
    ASSET_MCP_DELETION_AUDIT_MESSAGE,
    ASSET_WRITE_AUDIT_MESSAGES,
)
from ciclosec.common.models import ConfigurationState
from ciclosec.findings.models import (
    SecurityPolicy,
    SecurityPolicyEvaluation,
    SecurityPolicyException,
    SecurityPolicyVersion,
    SecurityPolicyViolation,
)
from ciclosec.intelligence.models import ManualSyncAuditEntry
from ciclosec.inventory.models import (
    LicenseCatalogSnapshot,
    LicenseExportAuditEntry,
    LicenseGroup,
    LicenseGroupMember,
)
from ciclosec.scans.models import ReportAuditEntry
from ciclosec.scans.services import SCAN_AUDIT_MESSAGES, SCHEDULE_AUDIT_MESSAGES

_SCHEDULE_AUDIT_DETAILS = {
    message: (operation, channel)
    for operation, messages in SCHEDULE_AUDIT_MESSAGES.items()
    for channel, message in messages.items()
}
_SCAN_CHANGE_DETAILS = {
    **{message: ("Cancelación en cola", channel)
       for channel, message in SCAN_AUDIT_MESSAGES[CHANGE].items()},
    **{
        f"Requested {kind} scan cancellation via {channel}": (
            f"Cancelación {kind}", channel
        )
        for kind in ("IP", "WEB")
        for channel in ("API", "dashboard", "MCP")
    },
}


def _lock_authorized_actor(request: HttpRequest) -> None:
    ConfigurationState.objects.select_for_update().get(pk=1)
    actor_id = request.user.pk
    if actor_id is None or not (
        get_user_model()
        .objects.select_for_update()
        .filter(pk=actor_id, is_active=True, is_superuser=True)
        .exists()
    ):
        raise PermissionDenied("An active superuser is required.")


def _is_last_usable_admin(user: User) -> bool:
    return bool(
        user.is_active
        and user.is_superuser
        and user.has_usable_password()
        and not (
            get_user_model()
            .objects.filter(is_active=True, is_superuser=True)
            .exclude(pk=user.pk)
            .exclude(password__startswith="!")
            .exists()
        )
    )


class AccountCreationForm(AdminUserCreationForm):
    confirm = forms.BooleanField(label="Confirmo la creación de esta cuenta")


class AccountChangeForm(UserChangeForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo los cambios de esta cuenta")

    def clean(self) -> dict[str, Any]:
        cleaned = super().clean()
        if cleaned is None:
            cleaned = self.cleaned_data
        if self.instance.pk and {"is_active", "is_superuser"} <= cleaned.keys():
            removing_admin = not cleaned["is_active"] or not cleaned["is_superuser"]
            active_admins = get_user_model().objects.filter(is_active=True, is_superuser=True)
            if (
                removing_admin
                and active_admins.filter(pk=self.instance.pk).exists()
                and not active_admins.exclude(pk=self.instance.pk).exists()
            ):
                raise forms.ValidationError(
                    "No se puede desactivar ni degradar al último superadministrador activo."
                )
            if removing_admin and _is_last_usable_admin(
                get_user_model().objects.get(pk=self.instance.pk)
            ):
                raise forms.ValidationError(
                    "Debe quedar al menos un superadministrador activo con contraseña utilizable."
                )
        return cleaned


class AccountPasswordForm(AdminPasswordChangeForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo el cambio de contraseña")

    def clean(self) -> dict[str, Any]:
        cleaned = super().clean()
        if cleaned is None:
            cleaned = self.cleaned_data
        if cleaned.get("set_usable_password") is False and _is_last_usable_admin(self.user):
            raise forms.ValidationError(
                "Debe quedar al menos un superadministrador activo con contraseña utilizable."
            )
        return cleaned


class GroupChangeForm(forms.ModelForm):  # type: ignore[type-arg]
    confirm = forms.BooleanField(label="Confirmo los cambios de este grupo")

    class Meta:
        model = Group
        fields = ("name", "permissions")


class SuperuserAuthenticationForm(AuthenticationForm):
    def confirm_login_allowed(self, user: User) -> None:
        super().confirm_login_allowed(user)
        if not user.is_superuser:
            raise self.get_invalid_login_error()


class CicloSecAdminSite(AdminSite):
    login_form = SuperuserAuthenticationForm

    def has_permission(self, request: HttpRequest) -> bool:
        return bool(request.user.is_active and request.user.is_superuser)

    def get_app_list(
        self, request: HttpRequest, app_label: str | None = None
    ) -> list[dict[str, Any]]:
        apps = super().get_app_list(request, app_label)
        for app in apps:
            if app["app_label"] == "admin":
                for model in app["models"]:
                    if model["object_name"] == "LogEntry":
                        model["name"] = "Auditoría de activos y escaneos"
        return apps


class AccountAdmin(UserAdmin):  # type: ignore[type-arg]
    form = AccountChangeForm
    add_form = AccountCreationForm
    change_password_form = AccountPasswordForm
    change_user_password_template = "admin/ciclosec_change_password.html"

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def get_fieldsets(self, request: HttpRequest, obj: Any = None) -> Any:
        return (*super().get_fieldsets(request, obj), ("Confirmación", {"fields": ("confirm",)}))

    def _lock_authorized_actor(self, request: HttpRequest) -> None:
        # All account-admin writes acquire the same row before reading the actor or target.
        _lock_authorized_actor(request)

    def changeform_view(
        self,
        request: HttpRequest,
        object_id: str | None = None,
        form_url: str = "",
        extra_context: dict[str, Any] | None = None,
    ) -> HttpResponse:
        if request.method != "POST":
            return super().changeform_view(request, object_id, form_url, extra_context)
        with transaction.atomic():
            self._lock_authorized_actor(request)
            return super().changeform_view(request, object_id, form_url, extra_context)

    def user_change_password(
        self, request: HttpRequest, id: str, form_url: str = ""
    ) -> HttpResponse:
        if request.method != "POST":
            return super().user_change_password(request, id, form_url)
        with transaction.atomic():
            self._lock_authorized_actor(request)
            return super().user_change_password(request, id, form_url)


class ManagedGroupAdmin(GroupAdmin):
    form = GroupChangeForm
    fieldsets = ((None, {"fields": ("name", "permissions", "confirm")}),)

    def changeform_view(
        self,
        request: HttpRequest,
        object_id: str | None = None,
        form_url: str = "",
        extra_context: dict[str, Any] | None = None,
    ) -> HttpResponse:
        if request.method != "POST":
            return super().changeform_view(request, object_id, form_url, extra_context)
        with transaction.atomic():
            _lock_authorized_actor(request)
            return super().changeform_view(request, object_id, form_url, extra_context)

    def delete_view(
        self, request: HttpRequest, object_id: str, extra_context: dict[str, Any] | None = None
    ) -> HttpResponse:
        if request.method != "POST":
            return super().delete_view(request, object_id, extra_context)
        if request.POST.get("post") != "yes":
            return HttpResponseBadRequest("Explicit confirmation is required.")
        with transaction.atomic():
            _lock_authorized_actor(request)
            return super().delete_view(request, object_id, extra_context)

    def changelist_view(
        self, request: HttpRequest, extra_context: dict[str, Any] | None = None
    ) -> HttpResponse:
        if request.method != "POST":
            return super().changelist_view(request, extra_context)
        if "post" in request.POST and request.POST["post"] != "yes":
            return HttpResponseBadRequest("Explicit confirmation is required.")
        with transaction.atomic():
            _lock_authorized_actor(request)
            return super().changelist_view(request, extra_context)

    def save_related(self, request: HttpRequest, form: Any, formsets: Any, change: bool) -> None:
        before = list(form.instance.permissions.order_by("pk").values_list("pk", flat=True))
        super().save_related(request, form, formsets, change)
        after = list(form.instance.permissions.order_by("pk").values_list("pk", flat=True))
        request.__dict__["_ciclosec_group_permissions"] = (before, after)

    def _log_group(
        self, request: HttpRequest, obj: Group, action: int, message: list[dict[str, Any]]
    ) -> LogEntry:
        actor_id = request.user.pk
        if actor_id is None:
            raise PermissionDenied("An active superuser is required.")
        return LogEntry.objects.create(
            user_id=actor_id,
            content_type=ContentType.objects.get_for_model(obj),
            object_id=str(obj.pk),
            object_repr=f"auth.Group #{obj.pk}",
            action_flag=action,
            change_message=json.dumps(message),
        )

    def log_addition(self, request: HttpRequest, obj: Group, message: Any) -> LogEntry:
        _, after = request.__dict__["_ciclosec_group_permissions"]
        return self._log_group(
            request,
            obj,
            ADDITION,
            [*message, {"changed": {"fields": [f"Permission IDs: {after}"]}}],
        )

    def log_change(self, request: HttpRequest, obj: Group, message: Any) -> LogEntry:
        before, after = request.__dict__["_ciclosec_group_permissions"]
        return self._log_group(
            request,
            obj,
            CHANGE,
            [*message, {"changed": {"fields": [f"Permission IDs: {before} -> {after}"]}}],
        )

    def log_deletions(self, request: HttpRequest, queryset: Any) -> list[LogEntry]:
        entries = []
        for obj in queryset:
            permission_ids = list(obj.permissions.order_by("pk").values_list("pk", flat=True))
            entries.append(
                self._log_group(
                    request,
                    obj,
                    DELETION,
                    [
                        {
                            "changed": {
                                "fields": [
                                    f"Permission IDs: {permission_ids}",
                                    f"Member count: {obj.user_set.count()}",
                                ]
                            }
                        }
                    ],
                )
            )
        return entries


class ManualSyncAuditAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    list_display = ("created_at", "actor", "channel", "provider", "outcome", "reservation")
    list_filter = ("channel", "provider", "outcome")
    list_select_related = ("actor", "reservation")
    ordering = ("-created_at", "-id")
    readonly_fields = (
        "request_id",
        "actor",
        "channel",
        "provider",
        "reservation",
        "outcome",
        "created_at",
    )

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False


class ReportAuditAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    list_display = (
        "created_at", "actor", "asset_id_value", "scan_id_value", "format", "include_packages"
    )
    list_select_related = ("actor",)
    ordering = ("-created_at", "-id")
    readonly_fields = (
        "actor", "asset_id_value", "scan_id_value", "start", "end", "affected_status", "format",
        "include_packages", "include_evidence", "created_at",
    )

    def has_view_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return bool(request.user.is_active and request.user.is_superuser)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False


class SecurityAuditAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    list_display = ("action_time", "user", "content_type", "object_id", "operation", "channel")
    list_display_links = None
    list_filter = ("action_flag",)
    list_select_related = ("user", "content_type")
    search_fields = ("object_id", "user__username")
    ordering = ("-action_time", "-id")
    fields = ("action_time", "user", "content_type", "object_id", "action_flag", "channel")
    readonly_fields = fields
    actions = None

    def get_queryset(self, request: HttpRequest) -> QuerySet[LogEntry]:
        return (
            super()
            .get_queryset(request)
            .filter(
                (
                    Q(
                        action_flag=ADDITION,
                        change_message__in=ASSET_WRITE_AUDIT_MESSAGES[ADDITION].values(),
                    )
                    | Q(
                        action_flag=CHANGE,
                        change_message__in=ASSET_WRITE_AUDIT_MESSAGES[CHANGE].values(),
                    )
                    | Q(action_flag=DELETION, change_message__in=[
                        ASSET_DELETION_AUDIT_MESSAGE, ASSET_MCP_DELETION_AUDIT_MESSAGE,
                    ])
                )
                & Q(
                    content_type__app_label="assets",
                    content_type__model__in=(
                        "asset", "repository", "containerimage", "webtarget", "iptarget",
                    ),
                )
                | Q(
                    content_type__app_label="assets",
                    content_type__model="asset",
                    action_flag=CHANGE,
                    change_message__in=_SCHEDULE_AUDIT_DETAILS,
                )
                | (
                    Q(content_type__app_label="scans", content_type__model="scanrun")
                    & (
                        Q(
                            action_flag=ADDITION,
                            change_message__in=SCAN_AUDIT_MESSAGES[ADDITION].values(),
                        )
                        | Q(
                            action_flag=CHANGE,
                            change_message__in=_SCAN_CHANGE_DETAILS,
                        )
                    )
                )
            )
        )

    @admin.display(description="Acción")
    def operation(self, obj: LogEntry) -> str:
        if obj.content_type and obj.content_type.app_label == "scans":
            return (
                "Solicitud manual" if obj.action_flag == ADDITION
                else _SCAN_CHANGE_DETAILS[obj.change_message][0]
            )
        if obj.change_message in _SCHEDULE_AUDIT_DETAILS:
            operation, _ = _SCHEDULE_AUDIT_DETAILS[obj.change_message]
            return {
                "enable": "Programación habilitada",
                "disable": "Programación deshabilitada",
            }[operation]
        return {ADDITION: "Alta", CHANGE: "Guardado", DELETION: "Borrado"}[obj.action_flag]

    @admin.display(description="Canal", ordering="change_message")
    def channel(self, obj: LogEntry) -> str:
        if obj.content_type and obj.content_type.app_label == "scans":
            if obj.action_flag == CHANGE:
                return _SCAN_CHANGE_DETAILS[obj.change_message][1]
            return next(
                channel
                for channel, message in SCAN_AUDIT_MESSAGES[obj.action_flag].items()
                if obj.change_message == message
            )
        if obj.change_message in _SCHEDULE_AUDIT_DETAILS:
            return _SCHEDULE_AUDIT_DETAILS[obj.change_message][1]
        if obj.action_flag == DELETION and obj.change_message == ASSET_DELETION_AUDIT_MESSAGE:
            return "API"
        if obj.action_flag == DELETION and obj.change_message == ASSET_MCP_DELETION_AUDIT_MESSAGE:
            return "MCP"
        return next(
            channel
            for channel, message in ASSET_WRITE_AUDIT_MESSAGES[obj.action_flag].items()
            if obj.change_message == message
        )

    def changelist_view(
        self, request: HttpRequest, extra_context: dict[str, Any] | None = None
    ) -> HttpResponse:
        context = {**(extra_context or {}), "title": "Auditoría de activos y escaneos"}
        return super().changelist_view(request, extra_context=context)

    def has_view_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return bool(obj is None and request.user.is_active and request.user.is_superuser)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False


admin_site = CicloSecAdminSite(name="admin")
admin_site.register(get_user_model(), AccountAdmin)
admin_site.register(Group, ManagedGroupAdmin)
admin_site.register(ManualSyncAuditEntry, ManualSyncAuditAdmin)
admin_site.register(ReportAuditEntry, ReportAuditAdmin)
admin_site.register(LogEntry, SecurityAuditAdmin)


class LicenseGroupMemberInline(admin.TabularInline):  # type: ignore[type-arg]
    model = LicenseGroupMember
    extra = 1
    readonly_fields = ("added_by", "created_at")


class LicenseGroupAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    list_display = ("name", "description", "updated_at")
    search_fields = ("name", "description", "members__license_identifier")
    inlines = [LicenseGroupMemberInline]
    readonly_fields = ("created_by", "updated_by", "created_at", "updated_at")

    def save_model(self, request: HttpRequest, obj: LicenseGroup, form: Any, change: bool) -> None:
        _lock_authorized_actor(request)
        if not change:
            obj.created_by_id = request.user.pk
        obj.updated_by_id = request.user.pk
        super().save_model(request, obj, form, change)


class LicenseCatalogSnapshotAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    list_display = (
        "spdx_version", "provider_version", "checksum_sha256", "is_active", "created_at"
    )
    readonly_fields = tuple(field.name for field in LicenseCatalogSnapshot._meta.fields)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False


admin_site.register(LicenseGroup, LicenseGroupAdmin)
admin_site.register(LicenseCatalogSnapshot, LicenseCatalogSnapshotAdmin)


class LicenseExportAuditAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    list_display = (
        "actor", "asset", "sbom_document", "row_count", "channel", "created_at"
    )
    readonly_fields = tuple(field.name for field in LicenseExportAuditEntry._meta.fields)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False


admin_site.register(LicenseExportAuditEntry, LicenseExportAuditAdmin)


class ReadOnlyPolicyAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(
        self, request: HttpRequest, obj: object | None = None,
    ) -> bool:
        return bool(request.user.is_active and request.user.is_superuser)

    def has_delete_permission(
        self, request: HttpRequest, obj: object | None = None,
    ) -> bool:
        return False

    def get_readonly_fields(
        self, request: HttpRequest, obj: object | None = None,
    ) -> tuple[str, ...]:
        if obj is None:
            return ()
        return tuple(field.name for field in obj._meta.fields)  # type: ignore[attr-defined]


class SecurityPolicyAdmin(ReadOnlyPolicyAdmin):
    list_display = ("name", "scope", "project", "tag", "enabled", "updated_at")
    list_filter = ("scope", "enabled")


class SecurityPolicyVersionAdmin(ReadOnlyPolicyAdmin):
    list_display = ("policy", "version", "created_by", "created_at")
    list_filter = ("policy__scope",)


class SecurityPolicyExceptionAdmin(ReadOnlyPolicyAdmin):
    list_display = ("policy_version", "rule_id", "scope", "expires_at", "revoked_at")
    list_filter = ("scope", "revoked_at")


class SecurityPolicyEvaluationAdmin(ReadOnlyPolicyAdmin):
    list_display = (
        "policy_version", "asset", "scan_run", "outcome", "execution_status", "created_at"
    )
    list_filter = ("outcome", "execution_status")


class SecurityPolicyViolationAdmin(ReadOnlyPolicyAdmin):
    list_display = ("evaluation", "rule_id", "outcome", "state")
    list_filter = ("outcome", "state")


admin_site.register(SecurityPolicy, SecurityPolicyAdmin)
admin_site.register(SecurityPolicyVersion, SecurityPolicyVersionAdmin)
admin_site.register(SecurityPolicyException, SecurityPolicyExceptionAdmin)
admin_site.register(SecurityPolicyEvaluation, SecurityPolicyEvaluationAdmin)
admin_site.register(SecurityPolicyViolation, SecurityPolicyViolationAdmin)
