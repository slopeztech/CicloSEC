"""HTTP adapters for the shared report service."""

from typing import cast

from django import forms
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils.dateparse import parse_datetime
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET
from rest_framework.permissions import BasePermission
from rest_framework.renderers import BaseRenderer, JSONRenderer
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from ciclosec.common.permissions import ActiveAuthenticated
from ciclosec.findings.models import Finding
from ciclosec.scans.report_renderers import FORMATS, ReportFormat, render_report
from ciclosec.scans.reports import ReportError, build_report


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


def _output(form: ReportForm) -> HttpResponse:
    data = form.cleaned_data
    try:
        report = build_report(
            scan_id=data["scan_id"], asset_id=data["asset_id"],
            start=data["start"], end=data["end"],
            affected_status=data["affected_status"] or None,
        )
        format = cast(ReportFormat, data["format"])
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
    response["Content-Security-Policy"] = "default-src 'none'; style-src 'none'; sandbox"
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


@never_cache
@login_required
@require_GET
def reports_page(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    initial = {key: request.GET.get(key) for key in ("scan_id", "asset_id") if request.GET.get(key)}
    return render(
        request, "web/reports.html", {"form": ReportForm(initial=initial), "active_nav": "reports"}
    )


@never_cache
@login_required
@require_GET
def reports_render(request: HttpRequest) -> HttpResponse:
    if not request.user.is_active:
        return HttpResponse(status=403)
    form = ReportForm(request.GET)
    if _validate_query(form, request):
        try:
            return _output(form)
        except ReportError:
            pass
    return render(request, "web/reports.html", {"form": form, "active_nav": "reports"}, status=400)


@method_decorator(never_cache, name="dispatch")
class ReportAPIView(APIView):
    permission_classes: list[type[BasePermission]] = [ActiveAuthenticated]
    http_method_names = ["get", "head", "options"]

    def perform_content_negotiation(
        self, request: Request, force: bool = False
    ) -> tuple[BaseRenderer, str]:
        # "format" selects the exported file, not DRF's response renderer.
        return JSONRenderer(), "application/json"

    def get(self, request: Request) -> HttpResponse | Response:
        form = ReportForm(request.query_params)
        if _validate_query(form, request._request):
            try:
                response = _output(form)
                response["Cache-Control"] = "no-store"
                return response
            except ReportError:
                pass
        return Response({"errors": form.errors.get_json_data()}, status=400)
