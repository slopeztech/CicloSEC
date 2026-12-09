"""Authenticated pages for managing and exploring registered assets."""

import logging
from typing import Any

from django import forms as django_forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import BooleanField, Case, F, Q, Value, When
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext, gettext_noop
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST
from rest_framework.exceptions import PermissionDenied as DRFPermissionDenied

from ciclosec.assets.access import (
    project_ids_for_actor,
    project_isolation_enabled,
    visible_assets,
    visible_findings,
    visible_scans,
)
from ciclosec.assets.api.views import AssetViewSet, IPTargetViewSet, WebTargetViewSet
from ciclosec.assets.ip_targets import update_ip_target
from ciclosec.assets.models import (
    Asset,
    ContainerImage,
    IPAuthorizationEvent,
    IPTarget,
    Repository,
    WebTarget,
    WebVerificationEvent,
)
from ciclosec.assets.services import (
    record_asset_write,
    scan_source_status_for_asset,
    update_container_image_source,
    update_repository_source,
)
from ciclosec.assets.web_targets import update_web_target
from ciclosec.common.config import ConfigurationError
from ciclosec.common.models import ConfigurationState
from ciclosec.common.permissions import OPERATOR_REVOKED, lock_active_operator
from ciclosec.common.settings_service import (
    ConfigurationConflict,
    beat_instance_statuses,
    configuration_snapshot,
    get_effective_config,
    update_configuration,
)
from ciclosec.findings.models import Finding
from ciclosec.findings.services import (
    FindingDecisionError,
    effective_finding_decision,
    latest_finding_observations,
    recent_decision_events,
    review_finding,
    serialize_finding_decision,
)
from ciclosec.intelligence.manual_sync_service import (
    ManualSyncConfirmationRequired,
    ManualSyncProviderInvalid,
    ManualSyncUnavailable,
    get_manual_sync_status,
    request_manual_sync,
)
from ciclosec.intelligence.models import (
    AdvisoryRecord,
    IntelligenceSource,
    ManualSyncAuditEntry,
    SyncRun,
)
from ciclosec.intelligence.services import get_source_freshness
from ciclosec.inventory.services import (
    get_license_catalog,
    list_asset_components,
    list_asset_licenses,
    list_asset_services,
)
from ciclosec.project.celery import schedule_entries
from ciclosec.scans.api.serializers import ScanRunSerializer
from ciclosec.scans.api.views import ScanRunViewSet
from ciclosec.scans.models import ScanRun
from ciclosec.scans.scheduling import describe_schedule, schedule_interval_key
from ciclosec.scans.services import (
    get_scan_queue_status,
    scan_diagnostic_messages,
    uncertain_dispatch_condition,
)
from ciclosec.web.forms import (
    PROVIDER_SCHEDULE_OPTIONS,
    SETTINGS_OPTIONS,
    AssetForm,
    AssetSearchForm,
    ConfigurationOptionForm,
    ContainerImageForm,
    FindingDecisionForm,
    FindingFilterForm,
    HistoryFilterForm,
    IPTargetForm,
    RepositoryForm,
    SBOMFilterForm,
    WebTargetForm,
)
from ciclosec.web.labels import (
    ASSET_ENVIRONMENT_LABELS,
    ASSET_EXPOSURE_LABELS,
    ASSET_KIND_LABELS,
    PROVIDER_LABELS,
    display_label,
    provider_warning,
    review_error_message,
)
from ciclosec.web.preferences import InterfacePreferenceForm, preference_initial
from ciclosec.web.tool_inventory import check_release, infrastructure, inventory

PAGE_SIZE = 25
logger = logging.getLogger(__name__)

IP_AUTHORIZATION_LABELS = {
    "authorized": gettext_noop("Authorization granted"),
    "revoked": gettext_noop("Authorization revoked"),
    "scope_changed": gettext_noop("Scope changed"),
}
WEB_VERIFICATION_LABELS: dict[str, str] = {
    WebVerificationEvent.Outcome.CHALLENGE: gettext_noop("Challenge created"),
    WebVerificationEvent.Outcome.VERIFIED: gettext_noop("Verified"),
    WebVerificationEvent.Outcome.MISMATCH: gettext_noop("Challenge did not match"),
    WebVerificationEvent.Outcome.ERROR: gettext_noop("Verification unavailable"),
    WebVerificationEvent.Outcome.STALE: gettext_noop("Challenge changed or expired"),
    WebVerificationEvent.Outcome.SOURCE_CHANGED: gettext_noop("Source changed"),
}
WEB_VERIFICATION_METHOD_LABELS: dict[str, str] = {
    WebTarget.Method.DNS: "DNS TXT",
    WebTarget.Method.HTTPS: gettext_noop("HTTPS file"),
}


def _require_operator(request: HttpRequest) -> None:
    if not request.user.is_active or not (request.user.is_staff or request.user.is_superuser):
        raise PermissionDenied


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def configuration(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        raise PermissionDenied

    if request.method == "POST":
        if not request.user.is_superuser:
            raise PermissionDenied
        key = request.POST.get("option", "")
        if key not in SETTINGS_OPTIONS:
            return HttpResponse(gettext("Configuration option unavailable."), status=400)
        form = ConfigurationOptionForm(
            request.POST, key=key, revision=0, value=None, prefix=key.replace(".", "-")
        )
        if not form.is_valid():
            return HttpResponse(gettext("Check the value and confirm the change."), status=400)
        try:
            revision = update_configuration(
                actor=request.user,
                changes={key: form.cleaned_data["value"]},
                expected_revision=form.cleaned_data["revision"],
                confirm=form.cleaned_data["confirm"],
                base=settings.CICLOSEC_CONFIG,
            )
        except ConfigurationConflict:
            return HttpResponse(gettext("Configuration changed; reload the page."), status=409)
        except ConfigurationError:
            return HttpResponse(gettext("The value is invalid for this setting."), status=400)
        except (DatabaseError, ConfigurationState.DoesNotExist):
            logger.error("Configuration storage is unavailable or missing its state.")
            return HttpResponse(gettext("Configuration is unavailable."), status=503)
        if revision == form.cleaned_data["revision"]:
            messages.info(request, gettext("The value did not change; no audit event was created."))
        else:
            messages.success(request, gettext("Change saved and recorded in the audit log."))
        return redirect("settings")

    return render_configuration(request)


def render_configuration(
    request: HttpRequest, preference_form: InterfacePreferenceForm | None = None, status: int = 200
) -> HttpResponse:
    if preference_form is None:
        preference_form = InterfacePreferenceForm(initial=preference_initial(request))
    context: dict[str, Any] = {"active_nav": "settings", "preference_form": preference_form}
    if not request.user.is_superuser:
        return render(request, "web/settings.html", context, status=status)

    try:
        revision, config = configuration_snapshot(settings.CICLOSEC_CONFIG)
        beat_instances = beat_instance_statuses(revision)
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("Configuration storage or its contents are unavailable.")
        return HttpResponse(gettext("Configuration is unavailable."), status=503)
    values = config.model_dump(mode="python")
    forms: list[dict[str, object]] = []
    provider_forms: list[dict[str, object]] = []
    provider_intervals: dict[str, str] = {name: interval for name, interval, _ in schedule_entries}
    for key in SETTINGS_OPTIONS:
        if key in PROVIDER_SCHEDULE_OPTIONS:
            _, _, provider, field = key.split(".")
            provider_config = values["intelligence"]["providers"].get(provider, {})
            if field == "enabled":
                current: Any = provider_config.get("enabled", False)
            else:
                current = provider_config.get("refresh_interval") or provider_intervals[provider]
        else:
            current = values
            for part in key.split("."):
                if part in ("repositories", "container_images") and key.startswith(
                    "scanning.schedules."
                ):
                    current = current.get(part, "24h")
                else:
                    current = current[part]
        target = provider_forms if key in PROVIDER_SCHEDULE_OPTIONS else forms
        target.append(
            {
                "key": key,
                "group": {
                    "scanning": gettext("Scans"),
                    "docker": gettext("Local images"),
                    "intelligence": gettext("Intelligence"),
                    "notifications": gettext("Notifications"),
                    "mcp": "MCP",
                }.get(key.split(".")[0], gettext("Other options")),
                "form": ConfigurationOptionForm(
                    key=key, revision=revision, value=current, prefix=key.replace(".", "-")
                ),
            }
        )
    context.update(
        {
            "revision": revision,
            "options": forms,
            "provider_options": provider_forms,
            "beat_instances": beat_instances,
        }
    )
    return render(request, "web/settings.html", context, status=status)


def _page(request: HttpRequest, queryset: Any) -> Any:
    return Paginator(queryset, PAGE_SIZE).get_page(request.GET.get("page"))


def _page_links(request: HttpRequest, page: Any) -> dict[str, object]:
    def link(number: int) -> str:
        query = request.GET.copy()
        query["page"] = str(number)
        return f"?{query.urlencode()}"

    return {
        "page": page.number,
        "total_pages": page.paginator.num_pages,
        "previous_url": link(page.previous_page_number()) if page.has_previous() else None,
        "next_url": link(page.next_page_number()) if page.has_next() else None,
    }


@never_cache
@login_required
@transaction.atomic
def assets(request: HttpRequest) -> HttpResponse:
    form = AssetSearchForm(request.GET)
    queryset = visible_assets(request.user.pk).order_by("name", "id")
    if form.is_valid() and form.cleaned_data["q"]:
        queryset = queryset.filter(name__icontains=form.cleaned_data["q"])
    if form.is_valid() and form.cleaned_data["kind"]:
        queryset = queryset.filter(kind=form.cleaned_data["kind"])
    page = _page(request, queryset)
    return render(
        request,
        "web/assets.html",
        {
            "active_nav": "assets",
            "page": page,
            "asset_rows": [
                {
                    "asset": asset,
                    "kind_label": display_label(ASSET_KIND_LABELS, asset.kind),
                    "environment_label": display_label(ASSET_ENVIRONMENT_LABELS, asset.environment),
                    "exposure_label": display_label(ASSET_EXPOSURE_LABELS, asset.exposure),
                }
                for asset in page
            ],
            "pagination": _page_links(request, page),
            "form": form,
        },
        status=200 if form.is_valid() else 400,
    )


@never_cache
@login_required
@transaction.atomic
def asset_detail(request: HttpRequest, pk: int) -> HttpResponse:
    asset = get_object_or_404(visible_assets(request.user.pk), pk=pk)
    scans = asset.scan_runs.order_by("-created_at", "-id")[:5]
    config = get_effective_config()
    manual_scans_enabled = config.scanning.execution.allow_on_demand
    scanner_network_authorized = (
        asset.kind != Asset.Kind.REPOSITORY
        or config.scanning.execution.allow_repository_scanners_with_network
    )
    scan_request = ScanRunSerializer(data={"asset": asset.pk})
    active_scan = (
        asset.scan_runs.filter(status__in=[ScanRun.Status.QUEUED, ScanRun.Status.RUNNING])
        .order_by("created_at", "id")
        .first()
    )
    web_target = WebTarget.objects.filter(asset=asset).first()
    ip_target = IPTarget.objects.filter(asset=asset).first()
    openapi_document = (
        getattr(web_target, "openapi", None)
        if web_target and (request.user.is_staff or request.user.is_superuser)
        else None
    )
    return render(
        request,
        "web/asset_detail.html",
        {
            "active_nav": "assets",
            "asset": asset,
            "kind_label": display_label(ASSET_KIND_LABELS, asset.kind),
            "environment_label": display_label(ASSET_ENVIRONMENT_LABELS, asset.environment),
            "exposure_label": display_label(ASSET_EXPOSURE_LABELS, asset.exposure),
            "web_target": web_target,
            "ip_target": ip_target,
            "ip_authorization_events": [
                {
                    "event": event,
                    "outcome_label": display_label(IP_AUTHORIZATION_LABELS, event.outcome),
                }
                for event in (
                    IPAuthorizationEvent.objects.filter(asset_id_snapshot=asset.pk).order_by(
                        "-created_at", "-id"
                    )[:20]
                    if ip_target
                    else []
                )
            ],
            "openapi_document": openapi_document,
            "verification_events": [
                {
                    "event": event,
                    "outcome_label": display_label(WEB_VERIFICATION_LABELS, event.outcome),
                    "method_label": display_label(WEB_VERIFICATION_METHOD_LABELS, event.method),
                }
                for event in (
                    asset.verification_events.all()[:20] if web_target is not None else []
                )
            ],
            "scans": scans,
            "manual_scans_enabled": manual_scans_enabled,
            "scanner_network_authorized": scanner_network_authorized,
            "repository_scanner_use_local_databases": (
                config.scanning.execution.repository_scanner_use_local_databases
            ),
            "active_scan": active_scan,
            "can_scan": (
                manual_scans_enabled
                and scanner_network_authorized
                and active_scan is None
                and scan_request.is_valid()
            ),
            "scan_schedule": describe_schedule(asset),
            "schedule_interval": config.scanning.schedules.get(
                schedule_interval_key(asset.kind), "24h"
            ),
        },
    )


@never_cache
@login_required
@require_POST
def change_scan_schedule(request: HttpRequest, pk: int) -> HttpResponse:
    _require_operator(request)
    response = AssetViewSet.as_view({"post": "scan_schedule"})(
        request, pk=str(pk), audit_channel="dashboard"
    )
    if response.status_code == 403 and response.data.get("code") == OPERATOR_REVOKED:
        return HttpResponse(gettext("The account no longer has operator permissions."), status=403)
    if response.status_code == 202:
        messages.success(request, gettext("Schedule enabled and first scan requested."))
    elif response.status_code == 200:
        messages.success(request, gettext("Schedule disabled; active scans are not cancelled."))
    elif response.status_code == 503:
        messages.error(request, gettext("Schedule enabled, but delivery could not be confirmed."))
    elif response.status_code == 409:
        messages.error(
            request,
            gettext("The source changed, a scan is already active or the schedule is enabled."),
        )
    elif response.status_code == 429:
        messages.error(request, gettext("The queue is full; the schedule was not enabled."))
    elif response.status_code == 400:
        messages.error(request, gettext("Check the confirmation and the asset configuration."))
    elif (
        response.status_code == 403
        and response.data.get("code")
        == ScanRun.Diagnostic.REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED
    ):
        messages.error(
            request, gettext("Network authorization for repository scanners is disabled.")
        )
    else:
        return response
    return redirect("web-asset-detail", pk=pk)


@never_cache
@login_required
def asset_edit(request: HttpRequest, pk: int | None = None) -> HttpResponse:
    _require_operator(request)
    asset = get_object_or_404(Asset, pk=pk) if pk is not None else None
    kind = asset.kind if asset else request.GET.get("kind", Asset.Kind.REPOSITORY)
    if kind not in Asset.Kind.values:
        return HttpResponse(gettext("Invalid asset type."), status=400)
    source: Repository | ContainerImage | WebTarget | IPTarget | None = None
    if asset:
        if kind == Asset.Kind.REPOSITORY:
            source = Repository.objects.filter(asset=asset).first()
        elif kind == Asset.Kind.CONTAINER_IMAGE:
            source = ContainerImage.objects.filter(asset=asset).first()
        elif kind == Asset.Kind.IP_ADDRESS:
            source = IPTarget.objects.filter(asset=asset).first()
        else:
            source = WebTarget.objects.filter(asset=asset).first()
    data = request.POST if request.method == "POST" else None
    asset_form = AssetForm(data, instance=asset)
    source_form: django_forms.ModelForm[Any]
    if kind == Asset.Kind.REPOSITORY:
        source_form = RepositoryForm(data, instance=source)
    elif kind == Asset.Kind.CONTAINER_IMAGE:
        source_form = ContainerImageForm(data, instance=source)
    elif kind == Asset.Kind.IP_ADDRESS:
        source_form = IPTargetForm(data, instance=source if isinstance(source, IPTarget) else None)
    else:
        source_form = WebTargetForm(
            data, instance=source if isinstance(source, WebTarget) else None, kind=kind
        )
    asset_valid = asset_form.is_valid()
    source_valid = source_form.is_valid()
    if request.method == "POST" and asset_valid and source_valid:
        if request.user.pk is None:
            raise PermissionDenied
        try:
            with transaction.atomic():
                lock_active_operator(request.user)
                try:
                    with transaction.atomic():
                        saved_asset = asset_form.save(commit=False)
                        saved_asset.kind = kind
                        saved_asset.save()
                        saved_source = source_form.save(commit=False)
                        saved_source.asset = saved_asset
                        if isinstance(saved_source, ContainerImage) and saved_source.pk:
                            update_container_image_source(
                                saved_source,
                                asset=saved_asset,
                                image_reference=saved_source.image_reference,
                            )
                        elif isinstance(saved_source, Repository) and saved_source.pk:
                            update_repository_source(
                                saved_source,
                                asset=saved_asset,
                                provider=saved_source.provider,
                                owner=saved_source.owner,
                                repository_name=saved_source.repository_name,
                                ref=saved_source.ref,
                                credential_env=saved_source.credential_env,
                            )
                        elif isinstance(saved_source, WebTarget) and saved_source.pk:
                            update_web_target(
                                saved_source,
                                actor_id=request.user.pk,
                                values={
                                    "host": saved_source.host,
                                    "scheme": saved_source.scheme,
                                    "port": saved_source.port,
                                    "path_scope": saved_source.path_scope,
                                },
                            )
                        elif isinstance(saved_source, IPTarget) and saved_source.pk:
                            update_ip_target(
                                saved_source,
                                actor_id=request.user.pk,
                                expected_revision=saved_source.source_revision,
                                values={
                                    key: getattr(saved_source, key)
                                    for key in (
                                        "address",
                                        "ports",
                                        "max_ports",
                                        "timeout_seconds",
                                        "interval_seconds",
                                        "port_delay_seconds",
                                    )
                                },
                            )
                        else:
                            saved_source.save()
                except IntegrityError:
                    source_form.add_error(
                        None, gettext("The asset could not be saved due to a data conflict.")
                    )
                else:
                    record_asset_write(
                        actor_id=request.user.pk,
                        obj=saved_asset,
                        created=asset is None,
                        channel="dashboard",
                    )
                    record_asset_write(
                        actor_id=request.user.pk,
                        obj=saved_source,
                        created=source is None,
                        channel="dashboard",
                    )
                    messages.success(request, gettext("Asset saved successfully."))
                    return redirect("web-asset-detail", pk=saved_asset.pk)
        except DRFPermissionDenied as error:
            if not isinstance(error.detail, dict) or error.detail.get("code") != OPERATOR_REVOKED:
                raise
            return HttpResponse(
                gettext("The account no longer has operator permissions."), status=403
            )
    return render(
        request,
        "web/asset_form.html",
        {
            "active_nav": "assets",
            "asset": asset,
            "kind": kind,
            "asset_form": asset_form,
            "source_form": source_form,
        },
    )


@never_cache
@login_required
@require_POST
def web_target_verification(request: HttpRequest, pk: int, operation: str) -> HttpResponse:
    _require_operator(request)
    target = get_object_or_404(WebTarget, asset_id=pk)
    if operation not in ("challenge", "verify"):
        raise Http404
    response = WebTargetViewSet.as_view({"post": operation})(request, pk=str(target.pk))
    if response.status_code == 200:
        if operation == "challenge":
            messages.success(
                request, gettext("Challenge created. Publish it and request verification.")
            )
        else:
            messages.success(request, gettext("Ownership verified for 30 days."))
    elif response.status_code == 422:
        messages.error(
            request,
            gettext(
                "The retrieved value did not match the current challenge. Check the method, "
                "name and exact value. If using DNS, an earlier record may still be cached; "
                "wait and retry without creating a new challenge."
            ),
        )
    elif response.status_code == 503:
        messages.error(request, gettext("Verification could not be completed safely."))
    elif response.status_code == 409:
        messages.error(
            request, gettext("The challenge expired or the source changed; create a new one.")
        )
    elif response.status_code == 400:
        messages.error(request, gettext("Select a method and confirm the operation."))
    else:
        return response
    return redirect("web-asset-detail", pk=pk)


@never_cache
@login_required
@require_POST
def web_target_openapi(request: HttpRequest, pk: int) -> HttpResponse:
    _require_operator(request)
    target = get_object_or_404(WebTarget, asset_id=pk)
    response = WebTargetViewSet.as_view({"post": "openapi"})(
        request, pk=str(target.pk), audit_channel="dashboard"
    )
    if response.status_code == 200:
        messages.success(request, gettext("OpenAPI document updated."))
    elif response.status_code == 400:
        messages.error(
            request, gettext("Document invalid, too large or contains external references.")
        )
    elif response.status_code == 409:
        messages.error(
            request, gettext("The scope changed. Review it before updating the document.")
        )
    else:
        return response
    return redirect("web-asset-detail", pk=pk)


@never_cache
@login_required
@require_POST
def request_scan(request: HttpRequest, pk: int) -> HttpResponse:
    _require_operator(request)
    asset = get_object_or_404(Asset, pk=pk)
    live_request = request.headers.get("X-CicloSec-Live") == "dashboard"
    if request.POST.get("asset") != str(pk):
        detail = gettext("The specified asset does not match.")
        if live_request:
            return JsonResponse({"detail": detail}, status=400)
        return HttpResponse(detail, status=400)
    response = ScanRunViewSet.as_view({"post": "create"})(request, audit_channel="dashboard")
    if response.status_code == 404:
        detail = gettext("The asset no longer exists.")
        if live_request:
            return JsonResponse({"detail": detail}, status=404)
        return HttpResponse(detail, status=404)
    if response.status_code == 403 and response.data.get("code") == OPERATOR_REVOKED:
        detail = gettext("The account no longer has operator permissions.")
        if live_request:
            return JsonResponse({"detail": detail}, status=403)
        return HttpResponse(detail, status=403)
    if response.status_code == 202:
        scan_id = response.data["id"]
        detail = gettext("Scan #%(scan_id)s requested.") % {"scan_id": scan_id}
        if live_request:
            return JsonResponse({"detail": detail, "scan_id": scan_id}, status=202)
        messages.success(request, detail)
        return redirect("web-scan-detail", pk=response.data["id"])
    if response.status_code == 503:
        detail = gettext(
            "Delivery could not be confirmed. Check the scan and worker before acting."
        )
        if live_request:
            return JsonResponse(
                {"detail": detail, "scan_id": response.data["scan_id"]},
                status=503,
            )
        messages.error(
            request,
            detail,
        )
        return redirect("web-scan-detail", pk=response.data["scan_id"])
    if response.status_code == 403:
        if (
            response.data.get("code")
            == ScanRun.Diagnostic.REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED
        ):
            detail = gettext("Network authorization for repository scanners is disabled.")
        else:
            detail = gettext("On-demand scans are disabled.")
    elif response.status_code == 409:
        detail = gettext("There is already an active scan for this asset. Check its history.")
    elif response.status_code == 429:
        detail = gettext("The scan queue is full. Check history before retrying.")
    else:
        detail = gettext(
            "The scan could not be requested. Check that the asset and its source are "
            "enabled and authorized in the configuration."
        )
    if live_request:
        payload: dict[str, object] = {"detail": detail}
        scan_id = response.data.get("scan_id")
        if scan_id is not None:
            payload["scan_id"] = scan_id
        return JsonResponse(payload, status=response.status_code)
    messages.error(request, detail)
    return redirect("web-asset-detail", pk=asset.pk)


@never_cache
@login_required
@transaction.atomic
def findings(request: HttpRequest) -> HttpResponse:
    form = FindingFilterForm(request.GET)
    queryset = visible_findings(
        request.user.pk,
        queryset=Finding.objects.select_related(
            "asset",
            "asset__repository",
            "asset__container_image",
            "scan_run",
            "vulnerability",
            "risk_assessment",
        ),
    )
    if not form.is_valid() or not form.cleaned_data["scan_id"]:
        queryset = latest_finding_observations(queryset)
    if form.is_valid():
        query = form.cleaned_data["q"]
        status = form.cleaned_data["status"]
        if query:
            queryset = queryset.filter(
                Q(external_id__icontains=query)
                | Q(package_name__icontains=query)
                | Q(asset__name__icontains=query)
            )
        if status:
            queryset = queryset.filter(affected_status=status)
        if form.cleaned_data["asset_id"]:
            queryset = queryset.filter(asset_id=form.cleaned_data["asset_id"])
        if form.cleaned_data["scan_id"]:
            queryset = queryset.filter(scan_run_id=form.cleaned_data["scan_id"])
    if form.is_valid() and form.cleaned_data["sort"] == "recent":
        queryset = queryset.order_by("-created_at", "-id")
    else:
        queryset = queryset.order_by(F("risk_assessment__score").desc(nulls_last=True), "-id")
    page = _page(request, queryset)
    return render(
        request,
        "web/findings.html",
        {
            "active_nav": "findings",
            "form": form,
            "page": page,
            "finding_rows": [
                {
                    "finding": finding,
                    "asset_source_status": scan_source_status_for_asset(
                        asset=finding.asset, metadata=finding.scan_run.metadata
                    ),
                }
                for finding in page
            ],
            "pagination": _page_links(request, page),
        },
        status=200 if form.is_valid() else 400,
    )


@never_cache
@login_required
@transaction.atomic
def finding_detail(request: HttpRequest, pk: int) -> HttpResponse:
    finding = get_object_or_404(
        visible_findings(
            request.user.pk,
            queryset=Finding.objects.select_related(
                "asset",
                "asset__repository",
                "asset__container_image",
                "scan_run",
                "vulnerability",
                "identity",
                "risk_assessment",
            ).prefetch_related("decision_events"),
        ),
        pk=pk,
    )
    decision = effective_finding_decision(finding)
    decision_summary = (
        serialize_finding_decision(decision, finding_id=finding.pk)
        if decision is not None else None
    )
    initial = None
    if decision_summary is not None:
        initial = {
            "status": decision_summary["effective_status"],
            "assignee": decision_summary["assignee_id"],
            "reason": decision_summary["reason"],
            "justification_type": decision_summary["justification_type"],
            "comment": decision_summary["comment"],
            "expires_at": decision_summary["expires_at"],
        }
    can_review = request.user.is_active and (
        request.user.is_staff or request.user.is_superuser
    )
    if request.user.is_active and project_isolation_enabled():
        project_ids = project_ids_for_actor(request.user.pk, permission="operate")
        can_review = (
            project_ids is None or finding.asset.project_id in project_ids
        )
    return render(
        request,
        "web/finding_detail.html",
        {
            "active_nav": "findings",
            "finding": finding,
            "decision_form": FindingDecisionForm(initial=initial),
            "current_decision": decision_summary,
            "can_review": can_review,
            "decision_events": recent_decision_events(finding),
            "asset_source_status": scan_source_status_for_asset(
                asset=finding.asset, metadata=finding.scan_run.metadata
            ),
        },
    )


@never_cache
@login_required
@require_POST
@transaction.atomic
def review_finding_view(request: HttpRequest, pk: int) -> HttpResponse:
    finding = get_object_or_404(visible_findings(request.user.pk), pk=pk)
    form = FindingDecisionForm(request.POST)
    if not form.is_valid():
        messages.error(request, gettext("Check the status, assignee and reason."))
        return redirect("web-finding-detail", pk=finding.pk)
    try:
        review_finding(
            finding_id=finding.pk,
            status=form.cleaned_data["status"],
            reason=form.cleaned_data["reason"],
            actor=request.user,
            assignee=form.cleaned_data["assignee"],
            justification_type=form.cleaned_data["justification_type"],
            comment=form.cleaned_data["comment"],
            expires_at=form.cleaned_data["expires_at"],
        )
    except FindingDecisionError as error:
        messages.error(request, review_error_message(str(error)))
        return redirect("web-finding-detail", pk=finding.pk)
    except PermissionDenied:
        return HttpResponse(
            gettext("You do not have permission to review this project."), status=403
        )
    messages.success(request, gettext("The human decision was recorded."))
    return redirect("web-finding-detail", pk=finding.pk)


@never_cache
@login_required
@transaction.atomic
def sbom(request: HttpRequest) -> HttpResponse:
    form = SBOMFilterForm(request.GET or None, actor_id=request.user.pk)
    result = None
    licenses = None
    service_inventory = None
    license_catalog = None
    can_export_licenses = False
    pagination = None
    if form.is_valid():
        asset = form.cleaned_data["asset"]
        scan_id = form.cleaned_data["scan_id"]
        if scan_id and not asset.scan_runs.filter(pk=scan_id).exists():
            form.add_error("scan_id", gettext("The scan does not belong to this asset."))
        else:
            page_number = request.GET.get("page", "1")
            try:
                number = max(1, int(page_number))
            except ValueError:
                form.add_error(None, gettext("The specified page is invalid."))
            else:
                result = list_asset_components(
                    asset_id=asset.pk,
                    scan_run_id=scan_id,
                    limit=PAGE_SIZE,
                    offset=(number - 1) * PAGE_SIZE,
                    actor_id=request.user.pk,
                )
                page = Paginator(range(result["total"]), PAGE_SIZE).get_page(number)
                if page.number != number:
                    result = list_asset_components(
                        asset_id=asset.pk,
                        scan_run_id=scan_id,
                        limit=PAGE_SIZE,
                        offset=(page.number - 1) * PAGE_SIZE,
                        actor_id=request.user.pk,
                    )
                licenses = list_asset_licenses(
                    asset_id=asset.pk,
                    scan_run_id=scan_id,
                    limit=PAGE_SIZE,
                    offset=(page.number - 1) * PAGE_SIZE,
                    status=form.cleaned_data["license_status"] or None,
                    actor_id=request.user.pk,
                )
                if result["sbom_format"]:
                    export_projects = project_ids_for_actor(
                        request.user.pk, permission="export_sbom"
                    )
                    can_export_licenses = (
                        export_projects is None or asset.project_id in export_projects
                    )
                    license_catalog = get_license_catalog()
                    service_inventory = list_asset_services(
                        asset_id=asset.pk,
                        scan_run_id=scan_id,
                        limit=100,
                        offset=0,
                        actor_id=request.user.pk,
                    )
                pagination = _page_links(request, page)
    return render(
        request,
        "web/sbom.html",
        {
            "active_nav": "sbom",
            "form": form,
            "result": result,
            "licenses": licenses,
            "service_inventory": service_inventory,
            "license_catalog": license_catalog,
            "can_export_licenses": can_export_licenses,
            "pagination": pagination,
        },
        status=400 if form.is_bound and form.errors else 200,
    )


@never_cache
@login_required
@transaction.atomic
def history(request: HttpRequest) -> HttpResponse:
    form = HistoryFilterForm(request.GET)
    queryset = (
        visible_scans(request.user.pk, queryset=ScanRun.objects.select_related("asset"))
        .annotate(
            delivery_uncertain=Case(
                When(uncertain_dispatch_condition(), then=Value(True)),
                default=Value(False),
                output_field=BooleanField(),
            )
        )
        .order_by("-created_at", "-id")
    )
    if form.is_valid() and form.cleaned_data["asset_id"]:
        queryset = queryset.filter(asset_id=form.cleaned_data["asset_id"])
    page = _page(request, queryset)
    return render(
        request,
        "web/history.html",
        {
            "active_nav": "history",
            "form": form,
            "page": page,
            "pagination": _page_links(request, page),
            "queue_status": get_scan_queue_status(actor_id=request.user.pk),
        },
        status=200 if form.is_valid() else 400,
    )


@never_cache
@login_required
@require_POST
def ip_target_authorization(request: HttpRequest, pk: int) -> HttpResponse:
    if not request.user.is_active or not request.user.is_superuser:
        raise PermissionDenied
    target = get_object_or_404(IPTarget, asset_id=pk)
    response = IPTargetViewSet.as_view({"post": "authorization"})(request, pk=str(target.pk))
    if response.status_code == 200:
        messages.success(request, gettext("IP authorization updated and audited."))
    elif response.status_code == 400:
        messages.error(request, gettext("Check the confirmation, scope and reference."))
    else:
        return response
    return redirect("web-asset-detail", pk=pk)


@never_cache
@login_required
@transaction.atomic
def scan_detail(request: HttpRequest, pk: int) -> HttpResponse:
    scan = get_object_or_404(
        visible_scans(request.user.pk, queryset=ScanRun.objects.select_related("asset")), pk=pk
    )
    port_page = (
        _page(request, scan.ports.order_by("port"))
        if scan.scanner_name == "tcp-inventory"
        else None
    )
    return render(
        request,
        "web/scan_detail.html",
        {
            "active_nav": "history",
            "scan": scan,
            "port_page": port_page,
            "port_pagination": _page_links(request, port_page) if port_page else None,
            "diagnostic_messages": [gettext(message) for message in scan_diagnostic_messages(scan)],
            "dispatch_uncertain": (
                scan.status == ScanRun.Status.QUEUED
                and isinstance(scan.metadata, dict)
                and (
                    scan.metadata.get("dispatch_uncertain") is True
                    or scan.metadata.get("initial_dispatch_pending") is True
                )
            ),
        },
    )


@never_cache
@login_required
@require_POST
@transaction.atomic
def cancel_queued_scan(request: HttpRequest, pk: int) -> HttpResponse:
    _require_operator(request)
    scan = get_object_or_404(visible_scans(request.user.pk), pk=pk)
    action = {
        "tcp-inventory": "cancel_ip",
        "web-posture": "cancel_web",
    }.get(scan.scanner_name, "cancel_queued")
    response = ScanRunViewSet.as_view({"post": action})(
        request, pk=str(pk), audit_channel="dashboard"
    )
    if response.status_code == 403 and response.data.get("code") == OPERATOR_REVOKED:
        return HttpResponse(gettext("The account no longer has operator permissions."), status=403)
    if response.status_code == 200:
        messages.success(request, gettext("Queued scan cancelled. No other scan has started."))
    elif response.status_code == 202:
        messages.success(request, gettext("Cancellation requested; wait for the process to stop."))
    elif response.status_code == 400:
        messages.error(request, gettext("Confirm that you want to cancel the queued scan."))
    elif response.status_code == 409:
        messages.error(request, gettext("The scan is no longer queued or may have started."))
    else:
        return response
    return redirect("web-scan-detail", pk=pk)


@never_cache
@login_required
def intelligence(request: HttpRequest) -> HttpResponse:
    actor_id = request.user.pk
    if actor_id is None:
        raise PermissionDenied
    can_sync = request.user.is_active and (request.user.is_staff or request.user.is_superuser)
    provider_choices = [
        (provider, display_label(PROVIDER_LABELS, provider))
        for provider, _ in AdvisoryRecord.Provider.choices
    ]
    sources = [
        {"label": label, "freshness": get_source_freshness(provider)}
        for provider, label in provider_choices
    ]
    runs = SyncRun.objects.order_by("-started_at", "-id")[:20]
    return render(
        request,
        "web/intelligence.html",
        {
            "active_nav": "intelligence",
            "sources": sources,
            "provider_choices": provider_choices,
            "runs": runs,
            "can_sync": can_sync,
            "manual_sync": get_manual_sync_status(actor=request.user) if can_sync else None,
            "tools": inventory(actor_id, include_workers=request.user.is_superuser),
            "infrastructure": infrastructure(),
        },
    )


@never_cache
@login_required
@require_POST
def request_tool_release_check(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active or not request.user.is_superuser:
        raise PermissionDenied
    if request.POST.get("confirm") != "true":
        messages.error(request, gettext("Confirm the external release lookup."))
        return redirect("/intelligence/?section=tools")
    try:
        check = check_release(actor_id=request.user.pk, key=request.POST.get("tool", ""))
    except ValueError:
        return HttpResponse(gettext("Select a supported tool."), status=400)
    if check.status == "succeeded":
        messages.success(request, gettext("Release lookup completed."))
    else:
        messages.error(request, gettext("Release lookup failed; check the source and retry."))
    return redirect("/intelligence/?section=tools")


@never_cache
@login_required
def intelligence_provider(request: HttpRequest, provider: str) -> HttpResponse:
    labels = dict(AdvisoryRecord.Provider.choices)
    if provider not in labels:
        raise Http404

    source = IntelligenceSource.objects.filter(provider=provider).first()
    cursor = (
        source.confirmed_cursor
        if source is not None and isinstance(source.confirmed_cursor, dict)
        else {}
    )
    version = cursor.get("catalog_version") or cursor.get("model_version")
    if not isinstance(version, str) or not version:
        version = None

    records = AdvisoryRecord.objects.filter(provider=provider)
    runs = SyncRun.objects.filter(provider=provider).order_by("-started_at", "-id")
    freshness = get_source_freshness(provider)
    distribution_sources = {
        "debian_osv": (
            "Debian",
            "https://security-tracker.debian.org/tracker/",
            "CC BY 4.0",
            "https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md",
        ),
        "ubuntu_osv": (
            "Ubuntu",
            "https://github.com/canonical/ubuntu-security-notices",
            "CC BY-SA 4.0",
            "https://github.com/canonical/ubuntu-security-notices/blob/main/LICENSE",
        ),
        "redhat_osv": (
            "Red Hat",
            "https://access.redhat.com/security/data",
            "CC BY 4.0",
            "https://creativecommons.org/licenses/by/4.0/",
        ),
        "alpine_osv": (
            "Alpine",
            "https://secdb.alpinelinux.org/",
            "CC BY-SA 4.0",
            "https://secdb.alpinelinux.org/license.txt",
        ),
    }
    return render(
        request,
        "web/intelligence_provider.html",
        {
            "active_nav": "intelligence",
            "provider": provider,
            "provider_label": display_label(PROVIDER_LABELS, provider),
            "freshness": freshness,
            "latest_warning": provider_warning(freshness.last_error),
            "version": version,
            "distribution_source": distribution_sources.get(provider),
            "osv_review_required": (
                provider == AdvisoryRecord.Provider.OSV or provider in distribution_sources
            )
            and cursor.get("review_required") is True,
            "record_count": records.count(),
            "active_record_count": records.filter(is_active=True).count(),
            "run_count": runs.count(),
            "runs": [
                {"run": run, "warning": provider_warning(run.error_summary)}
                for run in runs[:50]
            ],
        },
    )


@never_cache
@login_required
@require_POST
def request_intelligence_update(request: HttpRequest) -> HttpResponse:
    _require_operator(request)
    try:
        result = request_manual_sync(
            actor=request.user,
            confirm=request.POST.get("confirm") == "true",
            channel=ManualSyncAuditEntry.Channel.WEB,
            provider=request.POST.get("provider") or None,
        )
    except ManualSyncConfirmationRequired:
        messages.error(request, gettext("Confirm that you want to query external sources."))
    except ManualSyncProviderInvalid:
        messages.error(request, gettext("Select a valid intelligence provider."))
    except (DatabaseError, ManualSyncUnavailable):
        messages.error(
            request, gettext("The request could not be verified; check its status before retrying.")
        )
    else:
        providers = result["providers"]
        if any(
            item["status"] == "uncertain"
            or item["error"] in {"followup_delivery_pending", "followup_delivery_uncertain"}
            for item in providers
        ):
            messages.error(
                request, gettext("Some deliveries could not be confirmed; check their status.")
            )
        elif any(item["duplicate"] for item in providers):
            messages.warning(
                request,
                gettext(
                    "Some providers already had an active request; check each provider's status."
                ),
            )
        else:
            messages.success(
                request, gettext("Requests sent; check the progress of each provider.")
            )
    return redirect("intelligence")


@never_cache
@login_required
def integrations(request: HttpRequest) -> HttpResponse:
    return render(
        request,
        "web/integrations.html",
        {"active_nav": "integrations", "mcp_enabled": get_effective_config().mcp.enabled},
    )
