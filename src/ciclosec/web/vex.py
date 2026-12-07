"""VEX/VDR import, review, trust and export pages."""

from collections.abc import Iterable
from typing import Any

from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import QuerySet
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from ciclosec.assets.access import (
    project_ids_for_actor,
    require_asset_permission,
)
from ciclosec.assets.models import Asset, Project, ProjectVersion
from ciclosec.common.settings_service import get_effective_config
from ciclosec.inventory.models import VEXDocument, VEXStatement, VEXTrustedIssuer
from ciclosec.inventory.vex import (
    VEXValidationError,
    create_vex_trusted_issuer,
    export_vex_document,
    import_vex_document,
    review_vex_statement,
)

_SIGNATURE_ALGORITHMS = (
    "ES256", "ES384", "ES512", "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512", "Ed25519", "Ed448",
)


class VEXImportForm(forms.Form):
    asset = forms.ModelChoiceField(
        label="Activo",
        queryset=Asset.objects.filter(project__isnull=False),
    )
    version = forms.ModelChoiceField(
        label="Versión del proyecto",
        queryset=ProjectVersion.objects.filter(archived=False, project__archived=False),
    )
    profile = forms.ChoiceField(label="Perfil", choices=VEXDocument.Profile.choices)
    file = forms.FileField(label="Documento CycloneDX JSON")
    confirm = forms.BooleanField(label="Confirmo la importación firmada")

    def clean(self) -> dict[str, Any]:
        values = super().clean()
        if values is None:
            return {}
        asset = values.get("asset")
        version = values.get("version")
        if asset is not None and version is not None and asset.project_id != version.project_id:
            raise forms.ValidationError(
                "El activo y la versión deben pertenecer al mismo proyecto."
            )
        if version is not None and (version.archived or version.project.archived):
            raise forms.ValidationError("No se pueden importar documentos a una versión archivada.")
        return values


class VEXIssuerForm(forms.Form):
    project = forms.ModelChoiceField(
        label="Proyecto",
        queryset=Project.objects.filter(archived=False),
    )
    name = forms.CharField(label="Emisor", max_length=128)
    key_id = forms.CharField(label="Key ID JSF", max_length=256)
    public_key_pem = forms.CharField(label="Clave pública PEM")
    allowed_algorithms = forms.MultipleChoiceField(
        label="Algoritmos permitidos",
        choices=[(item, item) for item in _SIGNATURE_ALGORITHMS],
    )


class VEXReviewForm(forms.Form):
    status = forms.ChoiceField(
        choices=(
            (VEXStatement.ReviewStatus.ACCEPTED, "Aceptar como evidencia"),
            (VEXStatement.ReviewStatus.REJECTED, "Rechazar como evidencia"),
        )
    )
    rationale = forms.CharField(max_length=4000, widget=forms.Textarea(attrs={"rows": 2}))


class VEXExportForm(forms.Form):
    project = forms.ModelChoiceField(label="Proyecto", queryset=Project.objects.all())
    version = forms.ModelChoiceField(
        label="Versión",
        queryset=ProjectVersion.objects.filter(archived=False, project__archived=False),
    )
    profile = forms.ChoiceField(label="Perfil", choices=VEXDocument.Profile.choices)
    spec_version = forms.ChoiceField(
        label="CycloneDX",
        choices=tuple(
            (version, f"CycloneDX {version}")
            for version in ("1.4", "1.5", "1.6", "1.7")
        ),
    )
    statement_ids = forms.MultipleChoiceField(
        label="Afirmaciones aceptadas y sin conflicto",
        choices=(),
        widget=forms.CheckboxSelectMultiple,
    )

    def __init__(self, *args: Any, statement_choices: list[tuple[str, str]], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["statement_ids"] = forms.MultipleChoiceField(
            label="Afirmaciones aceptadas y sin conflicto",
            choices=statement_choices,
            widget=forms.CheckboxSelectMultiple,
        )

    def clean(self) -> dict[str, Any]:
        values = super().clean()
        if values is None:
            return {}
        project = values.get("project")
        version = values.get("version")
        if project is not None and version is not None and project.pk != version.project_id:
            raise forms.ValidationError("La versión debe pertenecer al proyecto seleccionado.")
        return values


def _actor_id(request: HttpRequest) -> int:
    if request.user.pk is None:
        raise PermissionDenied("An active account is required.")
    return request.user.pk


def _scoped_forms(actor_id: int) -> tuple[VEXImportForm, VEXExportForm]:
    operate_project_ids = project_ids_for_actor(actor_id, "operate")
    export_project_ids = project_ids_for_actor(actor_id, "export_vex")
    assets = Asset.objects.filter(project__isnull=False)
    operate_versions = ProjectVersion.objects.filter(archived=False, project__archived=False)
    export_projects = Project.objects.all()
    export_versions = ProjectVersion.objects.filter(archived=False, project__archived=False)
    if operate_project_ids is not None:
        assets = assets.filter(project_id__in=operate_project_ids)
        operate_versions = operate_versions.filter(project_id__in=operate_project_ids)
    if export_project_ids is not None:
        export_projects = export_projects.filter(pk__in=export_project_ids)
        export_versions = export_versions.filter(project_id__in=export_project_ids)
    statements = _exportable_statements(export_projects)
    choices = _statement_choices(statements)
    import_form = VEXImportForm()
    import_form.fields["asset"] = forms.ModelChoiceField(
        label="Activo",
        queryset=assets,
    )
    import_form.fields["version"] = forms.ModelChoiceField(
        label="Versión del proyecto",
        queryset=operate_versions,
    )
    export_form = VEXExportForm(statement_choices=choices)
    export_form.fields["project"] = forms.ModelChoiceField(
        label="Proyecto",
        queryset=export_projects,
    )
    export_form.fields["version"] = forms.ModelChoiceField(
        label="Versión",
        queryset=export_versions,
    )
    return (
        import_form,
        export_form,
    )


def _exportable_statements(export_projects: QuerySet[Project]) -> list[VEXStatement]:
    return list(VEXStatement.objects.filter(
        document__project_id__in=export_projects.values("pk"),
        review_status=VEXStatement.ReviewStatus.ACCEPTED,
        conflict=False,
    ).select_related("document").order_by("-created_at", "-pk")[:500])


def _statement_choices(statements: Iterable[VEXStatement]) -> list[tuple[str, str]]:
    return [
        (
            str(item.pk),
            f"{item.vulnerability_id} · {item.state or 'sin estado'} · "
            f"{item.document.project.name}",
        )
        for item in statements
    ]


@never_cache
@login_required
@require_GET
def vex_page(request: HttpRequest) -> HttpResponse:
    actor_id = _actor_id(request)
    import_form, export_form = _scoped_forms(actor_id)
    project_ids = project_ids_for_actor(actor_id, "read")
    documents = VEXDocument.objects.select_related("project", "project_version", "issuer")
    statements = VEXStatement.objects.select_related("document__project").order_by(
        "-created_at", "-pk"
    )
    issuers = VEXTrustedIssuer.objects.none()
    if project_ids is not None:
        documents = documents.filter(project_id__in=project_ids)
        statements = statements.filter(document__project_id__in=project_ids)
    if request.user.is_superuser:
        issuers = VEXTrustedIssuer.objects.select_related("project")
    return render(request, "web/vex.html", {
        "active_nav": "vex",
        "import_form": import_form,
        "export_form": export_form,
        "documents": documents[:50],
        "statements": statements[:200],
        "issuers": issuers,
        "issuer_form": VEXIssuerForm() if request.user.is_superuser else None,
    })


@never_cache
@login_required
@require_POST
@transaction.atomic
def vex_import(request: HttpRequest) -> HttpResponse:
    actor_id = _actor_id(request)
    import_form = VEXImportForm(request.POST, request.FILES)
    if not import_form.is_valid():
        return render(request, "web/vex.html", {
            "active_nav": "vex", "import_form": import_form,
            "export_form": _scoped_forms(actor_id)[1],
            "documents": VEXDocument.objects.none(),
            "statements": VEXStatement.objects.none(),
            "issuers": VEXTrustedIssuer.objects.none(),
        }, status=400)
    upload = import_form.cleaned_data["file"]
    maximum = get_effective_config().vex.max_document_bytes
    if upload.size > maximum:
        import_form.add_error("file", "El documento supera el límite configurado.")
        return render(request, "web/vex.html", {
            "active_nav": "vex", "import_form": import_form,
            "export_form": _scoped_forms(actor_id)[1],
            "documents": VEXDocument.objects.none(),
            "statements": VEXStatement.objects.none(),
            "issuers": VEXTrustedIssuer.objects.none(),
        }, status=413)
    try:
        asset = require_asset_permission(actor_id, import_form.cleaned_data["asset"].pk, "operate")
        version = import_form.cleaned_data["version"]
        if asset.project_id is None or asset.project_id != version.project_id:
            raise ValidationError("Activo y versión no pertenecen al mismo proyecto.")
        document, _created = import_vex_document(
            project_version_id=version.pk,
            profile=import_form.cleaned_data["profile"],
            payload=upload.read(maximum + 1),
            channel=VEXDocument.Channel.UI,
            actor_id=actor_id,
        )
    except VEXValidationError as error:
        import_form.add_error(None, str(error))
        return render(request, "web/vex.html", {
            "active_nav": "sbom", "import_form": import_form,
            "export_form": _scoped_forms(actor_id)[1],
            "documents": VEXDocument.objects.none(),
            "statements": VEXStatement.objects.none(),
            "issuers": VEXTrustedIssuer.objects.none(),
        }, status=400)
    except (PermissionDenied, PermissionError, ValidationError):
        import_form.add_error(None, "No se pudo autorizar la importación para este proyecto.")
        return render(request, "web/vex.html", {
            "active_nav": "vex", "import_form": import_form,
            "export_form": _scoped_forms(actor_id)[1],
            "documents": VEXDocument.objects.none(),
            "statements": VEXStatement.objects.none(),
            "issuers": VEXTrustedIssuer.objects.none(),
        }, status=403)
    return redirect(f"/vex/?import={document.pk}")


@never_cache
@login_required
@require_POST
@transaction.atomic
def vex_statement_review(request: HttpRequest, pk: int) -> HttpResponse:
    form = VEXReviewForm(request.POST)
    if not form.is_valid():
        return HttpResponse("La revisión requiere estado y justificación válidos.", status=400)
    try:
        review_vex_statement(
            actor_id=_actor_id(request),
            statement_id=pk,
            status=form.cleaned_data["status"],
            rationale=form.cleaned_data["rationale"],
        )
    except ObjectDoesNotExist:
        raise Http404 from None
    except (PermissionDenied, PermissionError, ValidationError):
        return HttpResponse("No se pudo autorizar la revisión de esta afirmación.", status=403)
    return redirect("vex")


@never_cache
@login_required
@require_POST
@transaction.atomic
def vex_export(request: HttpRequest) -> HttpResponse:
    actor_id = _actor_id(request)
    _import_form, _empty_export_form = _scoped_forms(actor_id)
    export_project_ids = project_ids_for_actor(actor_id, "export_vex")
    export_projects = Project.objects.all()
    if export_project_ids is not None:
        export_projects = export_projects.filter(pk__in=export_project_ids)
    export_form = VEXExportForm(
        request.POST,
        statement_choices=_statement_choices(
            _exportable_statements(export_projects)
        ),
    )
    if not export_form.is_valid():
        return HttpResponse("La selección de exportación no es válida.", status=400)
    values = export_form.cleaned_data
    try:
        content, checksum = export_vex_document(
            actor_id=actor_id,
            project_id=values["project"].pk,
            project_version_id=values["version"].pk,
            statement_ids=[int(value) for value in values["statement_ids"]],
            profile=values["profile"],
            spec_version=values["spec_version"],
            channel=VEXDocument.Channel.UI,
        )
    except ObjectDoesNotExist:
        raise Http404 from None
    except PermissionError:
        return HttpResponse("No se pudo autorizar la exportación.", status=403)
    except (PermissionDenied, ValidationError, VEXValidationError):
        return HttpResponse("La selección de exportación no es válida.", status=400)
    response = HttpResponse(content, content_type="application/vnd.cyclonedx+json")
    response["Content-Disposition"] = 'attachment; filename="ciclosec-vex-vdr.json"'
    response["X-Content-SHA256"] = checksum
    response["X-VEX-Signature"] = "unsigned"
    response["Cache-Control"] = "no-store"
    return response


@never_cache
@login_required
@require_POST
@transaction.atomic
def vex_add_issuer(request: HttpRequest) -> HttpResponse:
    if not request.user.is_superuser:
        return HttpResponse(
            "Solo un superusuario puede administrar emisores de confianza.",
            status=403,
        )
    form = VEXIssuerForm(request.POST)
    if not form.is_valid():
        return HttpResponse("Los datos del emisor no son válidos.", status=400)
    try:
        create_vex_trusted_issuer(
            actor_id=_actor_id(request),
            project_id=form.cleaned_data["project"].pk,
            name=form.cleaned_data["name"],
            key_id=form.cleaned_data["key_id"],
            public_key_pem=form.cleaned_data["public_key_pem"],
            allowed_algorithms=form.cleaned_data["allowed_algorithms"],
            channel="UI",
        )
    except ValidationError:
        return HttpResponse("No se pudo registrar la clave pública del emisor.", status=400)
    return redirect("vex")


@never_cache
@login_required
@require_POST
@transaction.atomic
def vex_revoke_issuer(request: HttpRequest, pk: int) -> HttpResponse:
    if not request.user.is_superuser or request.POST.get("confirm") != "true":
        return HttpResponse("Se requiere superusuario y confirmación explícita.", status=403)
    from ciclosec.inventory.vex import revoke_vex_trusted_issuer

    try:
        revoke_vex_trusted_issuer(
            actor_id=_actor_id(request),
            issuer_id=pk,
            channel="UI",
        )
    except VEXTrustedIssuer.DoesNotExist:
        raise Http404 from None
    except PermissionDenied:
        return HttpResponse("No se pudo autorizar la revocación del emisor.", status=403)
    return redirect("vex")
