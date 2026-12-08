"""Administrator interface for durable SBOM imports."""

import uuid

from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.translation import gettext, gettext_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from ciclosec.assets.models import Asset, ProjectVersion
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.inventory.imports import (
    ImportConflict,
    ImportQueueFull,
    cancel_import,
    create_import,
    download_import,
)
from ciclosec.inventory.limits import MAX_SBOM_SIZE_BYTES
from ciclosec.inventory.models import SBOMDocument, SBOMImport
from ciclosec.inventory.sbom import SBOMValidationError


class ImportForm(forms.Form):
    asset = forms.ModelChoiceField(
        label=gettext_lazy("Asset"), queryset=Asset.objects.filter(project__isnull=False)
    )
    version = forms.ModelChoiceField(
        label=gettext_lazy("Version"),
        queryset=ProjectVersion.objects.filter(archived=False, project__archived=False),
    )
    format = forms.ChoiceField(label=gettext_lazy("Format"), choices=SBOMDocument.Format.choices)
    file = forms.FileField(label="SBOM JSON")
    idempotency_key = forms.RegexField(
        label=gettext_lazy("Idempotency key"), regex=r"^[A-Za-z0-9._:-]{1,128}$", max_length=128,
        widget=forms.HiddenInput,
    )
    confirm = forms.BooleanField(label=gettext_lazy("I confirm the import"))


def _actor_id(request: HttpRequest) -> int:
    if request.user.pk is None:
        raise PermissionDenied("An active superuser is required.")
    return request.user.pk


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def imports_page(request: HttpRequest) -> HttpResponse:
    actor_id = _actor_id(request)
    _lock_administrator(actor_id)
    form = ImportForm(
        request.POST or None, request.FILES or None,
        initial={"idempotency_key": uuid.uuid4().hex},
    )
    status = 200
    if request.method == "POST":
        if form.is_valid():
            upload = form.cleaned_data["file"]
            if upload.size > MAX_SBOM_SIZE_BYTES:
                form.add_error("file", gettext("The file exceeds 10 MiB."))
                status = 413
            else:
                try:
                    job = create_import(
                        actor_id=actor_id, asset_id=form.cleaned_data["asset"].pk,
                        version_id=form.cleaned_data["version"].pk,
                        idempotency_key=form.cleaned_data["idempotency_key"],
                        sbom_format=form.cleaned_data["format"],
                        payload=upload.read(MAX_SBOM_SIZE_BYTES + 1), channel="UI",
                    )
                except ImportConflict:
                    form.add_error(None, gettext("The key already belongs to another import."))
                    status = 409
                except ImportQueueFull:
                    form.add_error(None, gettext("The import queue is full."))
                    status = 429
                except (ValidationError, ObjectDoesNotExist):
                    form.add_error(None, gettext("The file or selected project is invalid."))
                    status = 400
                else:
                    return redirect(f"{request.path}?job={job.pk}")
        else:
            status = 400
    jobs = (
        SBOMImport.objects.select_related("asset", "project_version__project")
        .defer("payload").order_by("-created_at", "-pk")
    )
    page = Paginator(jobs, 25).get_page(request.GET.get("page"))
    return render(request, "web/sbom_imports.html", {
        "active_nav": "sbom", "form": form, "page": page,
    }, status=status)


@never_cache
@login_required
@require_POST
def cancel_import_view(request: HttpRequest, pk: int) -> HttpResponse:
    if request.POST.get("confirm") != "true":
        return HttpResponse(gettext("Confirmation is required."), status=400)
    try:
        cancel_import(actor_id=_actor_id(request), import_id=pk, channel="UI")
    except SBOMImport.DoesNotExist:
        raise Http404 from None
    except ValidationError:
        return HttpResponse(gettext("The import has already finished."), status=409)
    return redirect("sbom-imports")


@never_cache
@login_required
@require_GET
def download_import_view(request: HttpRequest, pk: int) -> HttpResponse:
    try:
        content, checksum = download_import(actor_id=_actor_id(request), import_id=pk, channel="UI")
    except SBOMImport.DoesNotExist:
        raise Http404 from None
    except SBOMValidationError:
        return HttpResponse(gettext("The original is unavailable or invalid."), status=409)
    response = HttpResponse(content, content_type="application/json")
    response["Content-Disposition"] = 'attachment; filename="sbom.json"'
    response["X-Content-SHA256"] = checksum
    return response
