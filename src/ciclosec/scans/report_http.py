"""HTTP adapters for the shared report service."""

import logging
from typing import cast

from django import forms
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db import DatabaseError, transaction
from django.http import HttpRequest, HttpResponse, QueryDict
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.dateparse import parse_datetime
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import serializers
from rest_framework.permissions import BasePermission
from rest_framework.renderers import BaseRenderer, JSONRenderer
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.assets.access import visible_assets, visible_scans
from ciclosec.common.permissions import ActiveAuthenticated
from ciclosec.findings.models import Finding
from ciclosec.scans import report_history
from ciclosec.scans.models import ReportHistoryEntry, ScanRun
from ciclosec.scans.report_presentation import HTML_STYLE_HASH
from ciclosec.scans.report_renderers import FORMATS, ReportFormat, render_report
from ciclosec.scans.reports import ReportError, build_report, record_report_history

logger = logging.getLogger(__name__)


class ReportForm(forms.Form):
    scan_id = forms.IntegerField(required=False, min_value=1, max_value=2**63 - 1, label="Escaneo")
    asset_id = forms.IntegerField(required=False, min_value=1, max_value=2**63 - 1, label="Activo")
    start = forms.CharField(
        required=False, max_length=40, label="Desde (ISO 8601 con zona horaria)"
    )
    end = forms.CharField(
        required=False, max_length=40, label="Hasta exclusivo (ISO 8601 con zona horaria)"
    )
    affected_status = forms.ChoiceField(
        required=False,
        choices=[("", "Todos"), *Finding.AffectedStatus.choices],
        label="Estado de afectación",
    )
    format = forms.ChoiceField(
        choices=[(name, name.upper()) for name in FORMATS],
        initial="html",
        label="Formato",
    )
    include_packages = forms.BooleanField(
        required=False,
        label="Incluir nombres y versiones de paquetes (información sensible)",
        help_text="Solo en HTML, PDF, Markdown y XLSX. Comparte el informe con precaución.",
    )
    include_evidence = forms.BooleanField(
        required=False,
        label="Incluir evidencia de correlación normalizada (información sensible)",
        help_text="Incluye indicadores de correlación, nunca secretos ni evidencia cruda.",
    )
    include_licenses = forms.BooleanField(
        required=False,
        label="Incluir evidencia de licencias (información sensible)",
        help_text=(
            "Incluye declaraciones normalizadas, procedencia y catálogo; no es asesoría legal."
        ),
    )
    include_project_metrics = forms.BooleanField(
        required=False,
        label="Incluir métricas históricas agregadas del proyecto",
        help_text=(
            "Incluye las dos últimas instantáneas y su diferencia para el proyecto "
            "asignado; si no hay instantáneas, no se añade una tendencia."
        ),
    )

    def clean(self) -> dict[str, object]:
        data = super().clean()
        assert data is not None
        for field in ("start", "end"):
            value = data.get(field)
            if value:
                try:
                    parsed = parse_datetime(str(value))
                except ValueError:
                    parsed = None
                if parsed is None or parsed.utcoffset() is None:
                    self.add_error(field, "Usa una fecha ISO 8601 con zona horaria.")
                else:
                    data[field] = parsed
            else:
                data[field] = None
        return data


class DashboardReportForm(ReportForm):
    def __init__(
        self,
        data: QueryDict | None = None,
        *,
        initial: dict[str, object] | None = None,
        actor_id: int | None = None,
    ) -> None:
        super().__init__(data=data, initial=initial)
        for name, label in (("start", "Desde"), ("end", "Hasta exclusivo")):
            self.fields[name] = forms.DateTimeField(
                required=False,
                label=label,
                widget=forms.DateTimeInput(
                    attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"
                ),
            )
        self.fields["asset_id"].widget = forms.Select(
            choices=[
                ("", "Selecciona un activo"),
                *(
                    (asset.pk, f"{asset.name} (#{asset.pk})")
                    for asset in visible_assets(actor_id).order_by("name", "pk")
                ),
            ]
        )
        self.fields["scan_id"].widget = forms.Select(
            choices=[
                ("", "Selecciona un escaneo"),
                *(
                    (scan.pk, f"#{scan.pk} · {scan.asset.name} · {scan.get_status_display()}")
                    for scan in visible_scans(
                        actor_id, queryset=ScanRun.objects.select_related("asset")
                    ).order_by("-created_at", "-pk")
                ),
            ]
        )

    def clean(self) -> dict[str, object]:
        data = super().clean()
        for field in ("start", "end"):
            raw = self.data.get(field, "")
            if raw and "T" not in raw and " " not in raw:
                self.add_error(field, "Indica fecha y hora.")
        return data


def _output(form: ReportForm, *, actor_id: int, channel: str, record: bool = True) -> HttpResponse:
    data = form.cleaned_data
    try:
        report = build_report(
            actor_id=actor_id,
            scan_id=data["scan_id"],
            asset_id=data["asset_id"],
            start=data["start"],
            end=data["end"],
            affected_status=data["affected_status"] or None,
            include_packages=data["include_packages"],
            include_evidence=data["include_evidence"],
            include_licenses=data["include_licenses"],
            include_project_metrics=data["include_project_metrics"],
        )
        format = cast(ReportFormat, data["format"])
        if data["include_packages"] and format not in {"html", "pdf", "markdown", "xlsx"}:
            raise ReportError("Package details are only available in human-readable formats.")
        content = render_report(report, format)
    except ReportError as error:
        form.add_error(None, str(error))
        raise
    mime, extension = FORMATS[format]
    response = HttpResponse(content, content_type=mime)
    response["Content-Disposition"] = (
        f'{"inline" if format == "html" else "attachment"}; filename="ciclosec-report.{extension}"'
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = (
        f"default-src 'none'; style-src 'sha256-{HTML_STYLE_HASH}'; sandbox"
        if format == "html"
        else "default-src 'none'; style-src 'none'; sandbox"
    )
    if record:
        record_report_history(report, actor_id=actor_id, format=format, channel=channel)
    return response


def _validate_query(form: ReportForm, request: HttpRequest) -> bool:
    allowed = set(form.fields)
    extra = set(request.GET) - allowed
    duplicates = [key for key in request.GET if len(request.GET.getlist(key)) != 1]
    if extra or duplicates:
        form.is_valid()
        form.add_error(None, "Unsupported or repeated report parameter.")
        return False
    return form.is_valid()


def _report_context(request: HttpRequest, form: ReportForm) -> dict[str, object]:
    history = ReportHistoryEntry.objects.select_related("actor")
    history = history.filter(asset_id_value__in=visible_assets(request.user.pk).values("pk"))
    if not request.user.is_superuser:
        history = history.filter(actor_id=request.user.pk)
    page = Paginator(history, 25).get_page(request.GET.get("page"))
    rows = []
    for entry in page:
        query = QueryDict("", mutable=True)
        if entry.scan_id_value:
            query["scan_id"] = str(entry.scan_id_value)
        else:
            query["asset_id"] = str(entry.asset_id_value)
        for field in ("start", "end"):
            value = getattr(entry, field)
            if value:
                query[field] = value.isoformat()
        if entry.affected_status:
            query["affected_status"] = entry.affected_status
        query["format"] = entry.format
        if entry.include_packages:
            query["include_packages"] = "on"
        if entry.include_evidence:
            query["include_evidence"] = "on"
        if entry.include_licenses:
            query["include_licenses"] = "on"
        if entry.include_project_metrics:
            query["include_project_metrics"] = "on"
        rows.append({"entry": entry, "regenerate_query": query.urlencode()})
    return {
        "form": form,
        "active_nav": "reports",
        "report_history": page,
        "report_rows": rows,
        "report_timezone": settings.TIME_ZONE,
    }


@never_cache
@login_required
@require_GET
@transaction.atomic
def reports_page(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    initial: dict[str, object] = {
        key: request.GET.get(key) for key in ("scan_id", "asset_id") if request.GET.get(key)
    }
    return render(
        request,
        "web/reports.html",
        _report_context(request, DashboardReportForm(initial=initial, actor_id=request.user.pk)),
    )


@never_cache
@login_required
@require_GET
@transaction.atomic
def reports_render(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    form = DashboardReportForm(request.GET, actor_id=request.user.pk)
    if _validate_query(form, request):
        try:
            return _output(
                form, actor_id=request.user.pk, channel=ReportHistoryEntry.Channel.DASHBOARD
            )
        except ReportError:
            pass
        except DatabaseError:
            logger.exception("Could not save dashboard report history")
            return HttpResponse("No se pudo guardar el historial del informe.", status=503)
    return render(request, "web/reports.html", _report_context(request, form), status=400)


@never_cache
@login_required
@require_POST
@transaction.atomic
def reports_delete(request: HttpRequest, pk: int) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    history = ReportHistoryEntry.objects.all()
    if not request.user.is_superuser:
        history = history.filter(actor_id=request.user.pk)
    history = history.filter(asset_id_value__in=visible_assets(request.user.pk).values("pk"))
    get_object_or_404(history, pk=pk).delete()
    return redirect("reports")


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ReportAPIView(APIView):
    permission_classes: list[type[BasePermission]] = [ActiveAuthenticated]
    http_method_names = ["get", "head", "options"]

    def perform_content_negotiation(
        self, request: Request, force: bool = False
    ) -> tuple[BaseRenderer, str]:
        # "format" selects the exported file, not DRF's response renderer.
        return JSONRenderer(), "application/json"

    @extend_schema(
        parameters=[
            OpenApiParameter("scan_id", int),
            OpenApiParameter("asset_id", int),
            OpenApiParameter("start", OpenApiTypes.DATETIME),
            OpenApiParameter("end", OpenApiTypes.DATETIME),
            OpenApiParameter("affected_status", str),
            OpenApiParameter("format", str, required=True, enum=list(FORMATS)),
            OpenApiParameter("include_packages", bool),
            OpenApiParameter("include_evidence", bool),
            OpenApiParameter("include_licenses", bool),
            OpenApiParameter("include_project_metrics", bool),
        ],
        responses={200: OpenApiTypes.BINARY, 400: None, 403: None, 503: None},
    )
    def get(self, request: Request) -> HttpResponse | Response:
        if request.user.pk is None:
            return Response({"detail": "Active authentication required."}, status=403)
        form = ReportForm(request.query_params)
        if _validate_query(form, request._request):
            try:
                response = _output(
                    form,
                    actor_id=request.user.pk,
                    channel=ReportHistoryEntry.Channel.API,
                    record=request.method != "HEAD",
                )
                response["Cache-Control"] = "no-store"
                return response
            except ReportError:
                pass
            except DatabaseError:
                logger.exception("Could not save API report history")
                return Response({"detail": "Report history is unavailable."}, status=503)
        return Response({"errors": form.errors.get_json_data()}, status=400)


class ReportHistoryQuery(serializers.Serializer[dict[str, object]]):
    limit = serializers.IntegerField(min_value=1, max_value=100, default=50)
    offset = serializers.IntegerField(min_value=0, default=0)


class ReportHistoryItem(serializers.Serializer[dict[str, object]]):
    id = serializers.IntegerField()
    actor_id = serializers.IntegerField()
    asset_id_value = serializers.IntegerField()
    scan_id_value = serializers.IntegerField(allow_null=True)
    start = serializers.DateTimeField(allow_null=True)
    end = serializers.DateTimeField(allow_null=True)
    affected_status = serializers.CharField(allow_blank=True)
    format = serializers.CharField()
    include_packages = serializers.BooleanField()
    include_evidence = serializers.BooleanField()
    include_licenses = serializers.BooleanField()
    include_project_metrics = serializers.BooleanField()
    channel = serializers.CharField()
    created_at = serializers.DateTimeField()


class ReportHistoryPage(serializers.Serializer[dict[str, object]]):
    total = serializers.IntegerField()
    limit = serializers.IntegerField()
    offset = serializers.IntegerField()
    items = ReportHistoryItem(many=True)


class ReportHistoryConfirmation(serializers.Serializer[dict[str, object]]):
    confirm = serializers.BooleanField()


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ReportHistoryListAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(parameters=[ReportHistoryQuery], responses=ReportHistoryPage)
    def get(self, request: Request) -> Response:
        if request.user.pk is None:
            return Response({"detail": "Active authentication required."}, status=403)
        query = ReportHistoryQuery(data=request.query_params)
        query.is_valid(raise_exception=True)
        return Response(
            report_history.list_history(
                request.user.pk,
                "API",
                limit=query.validated_data["limit"],
                offset=query.validated_data["offset"],
            )
        )


@method_decorator(never_cache, name="dispatch")
@method_decorator(transaction.atomic, name="dispatch")
class ReportHistoryDetailAPIView(APIView):
    permission_classes = [ActiveAuthenticated]

    @extend_schema(request=ReportHistoryConfirmation, responses={204: None, 400: None, 404: None})
    def delete(self, request: Request, pk: int) -> Response:
        if request.user.pk is None:
            return Response({"detail": "Active authentication required."}, status=403)
        if not isinstance(request.data, dict) or request.data.get("confirm") is not True:
            return Response({"detail": "Explicit confirmation is required."}, status=400)
        try:
            report_history.delete_history(request.user.pk, pk, "API", confirm=True)
        except ReportHistoryEntry.DoesNotExist:
            return Response({"detail": "Report history entry not found."}, status=404)
        return Response(status=204)
