"""Server-rendered UI for project-confidential private advisories."""

from typing import Any

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.translation import gettext, gettext_lazy
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from ciclosec.assets.access import (
    project_ids_for_actor,
    project_isolation_enabled,
)
from ciclosec.assets.models import Project
from ciclosec.intelligence import private_advisories
from ciclosec.intelligence.models import PrivateAdvisory, PrivateAdvisoryRevision


class PrivateAdvisoryRevisionForm(forms.Form):
    confirm = forms.BooleanField(required=True, label=gettext_lazy("Confirm change"))
    title = forms.CharField(max_length=512, label=gettext_lazy("Title"))
    description = forms.CharField(
        required=False,
        max_length=12000,
        widget=forms.Textarea(attrs={"rows": 3}),
        label=gettext_lazy("Private description"),
    )
    severity = forms.ChoiceField(
        choices=[
            (PrivateAdvisoryRevision.Severity.CRITICAL, gettext_lazy("Critical")),
            (PrivateAdvisoryRevision.Severity.HIGH, gettext_lazy("High")),
            (PrivateAdvisoryRevision.Severity.MEDIUM, gettext_lazy("Medium")),
            (PrivateAdvisoryRevision.Severity.LOW, gettext_lazy("Low")),
            (PrivateAdvisoryRevision.Severity.UNKNOWN, gettext_lazy("Unknown")),
        ],
        label=gettext_lazy("Severity"),
    )
    ecosystem = forms.CharField(max_length=128, label=gettext_lazy("Ecosystem"))
    package_name = forms.CharField(max_length=512, label=gettext_lazy("Package"))
    package_purl = forms.CharField(required=False, max_length=2048, label="PURL")
    affected_versions_text = forms.CharField(
        required=False,
        max_length=512000,
        widget=forms.Textarea(attrs={"rows": 3}),
        label=gettext_lazy("Affected versions (one per line)"),
    )
    affected_scope_complete = forms.BooleanField(
        required=False,
        label=gettext_lazy("The list contains all known affected versions"),
    )
    fixed_version = forms.CharField(
        required=False,
        max_length=512,
        label=gettext_lazy("Fixed version"),
    )
    status = forms.ChoiceField(
        choices=[
            (PrivateAdvisoryRevision.Status.DRAFT, gettext_lazy("Draft")),
            (PrivateAdvisoryRevision.Status.PUBLISHED, gettext_lazy("Published")),
            (PrivateAdvisoryRevision.Status.WITHDRAWN, gettext_lazy("Withdrawn")),
        ],
        label=gettext_lazy("Status"),
    )
    change_reason = forms.CharField(
        min_length=8,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 2}),
        label=gettext_lazy("Reason for change"),
    )
    related_vulnerability_id = forms.IntegerField(
        required=False,
        min_value=1,
        label=gettext_lazy("Related public vulnerability ID"),
    )

    def clean_affected_versions_text(self) -> list[str]:
        value = self.cleaned_data["affected_versions_text"]
        versions = sorted({line.strip() for line in value.splitlines() if line.strip()})
        if len(versions) > 1000 or any(len(version) > 512 for version in versions):
            raise forms.ValidationError(gettext("Enter up to 1000 versions of 512 characters."))
        return versions

    def service_values(self) -> dict[str, Any]:
        values = dict(self.cleaned_data)
        values["affected_versions"] = values.pop("affected_versions_text")
        return values


class PrivateAdvisoryCreateForm(PrivateAdvisoryRevisionForm):
    advisory_id = forms.RegexField(
        regex=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
        max_length=128,
        label=gettext_lazy("Private identifier"),
    )


def _project_access(user: Any) -> tuple[list[Project], set[int]]:
    actor_id = user.pk
    if actor_id is None:
        raise DjangoPermissionDenied
    if project_isolation_enabled():
        readable = project_ids_for_actor(actor_id, "read")
        operable = project_ids_for_actor(actor_id, "operate")
        projects = Project.objects.order_by("name", "pk")
        if readable is not None:
            projects = projects.filter(pk__in=readable)
        if operable is None:
            operable_ids = set(projects.values_list("pk", flat=True))
        else:
            operable_ids = operable
    else:
        if not (user.is_staff or user.is_superuser):
            raise DjangoPermissionDenied
        projects = Project.objects.order_by("name", "pk")
        operable_ids = set(projects.values_list("pk", flat=True))
    return list(projects), operable_ids


def _revision_initial(revision: dict[str, Any]) -> dict[str, Any]:
    return {
        **revision,
        "affected_versions_text": "\n".join(revision["affected_versions"]),
        "related_vulnerability_id": revision["related_vulnerability_id"],
        "confirm": False,
    }


def _context(
    *,
    actor_id: int,
    projects: list[Project],
    operable_project_ids: set[int],
    selected_project: Project | None,
    create_form: PrivateAdvisoryCreateForm | None = None,
    revision_form: PrivateAdvisoryRevisionForm | None = None,
    revision_advisory_id: int | None = None,
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    total = 0
    if selected_project is not None:
        result = private_advisories.list_private_advisories(
            actor_id=actor_id,
            project_id=selected_project.pk,
            include_history=True,
        )
        total = result["total"]
        for item in result["items"]:
            current = item["current_revision"]
            rows.append(
                {
                    **item,
                    "revision_form": (
                        revision_form
                        if revision_advisory_id == item["id"] and revision_form is not None
                        else PrivateAdvisoryRevisionForm(initial=_revision_initial(current))
                    ),
                }
            )
    return {
        "active_nav": "private-advisories",
        "projects": projects,
        "selected_project": selected_project,
        "can_manage": (
            selected_project is not None and selected_project.pk in operable_project_ids
        ),
        "advisory_total": total,
        "advisory_rows": rows,
        "create_form": create_form or PrivateAdvisoryCreateForm(
            initial={"status": PrivateAdvisoryRevision.Status.DRAFT}
        ),
    }


def _render_page(
    request: HttpRequest,
    *,
    actor_id: int,
    projects: list[Project],
    operable_project_ids: set[int],
    selected_project: Project | None,
    create_form: PrivateAdvisoryCreateForm | None = None,
    revision_form: PrivateAdvisoryRevisionForm | None = None,
    revision_advisory_id: int | None = None,
    status_code: int = 200,
) -> HttpResponse:
    return render(
        request,
        "web/private_advisories.html",
        _context(
            actor_id=actor_id,
            projects=projects,
            operable_project_ids=operable_project_ids,
            selected_project=selected_project,
            create_form=create_form,
            revision_form=revision_form,
            revision_advisory_id=revision_advisory_id,
        ),
        status=status_code,
    )


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def private_advisories_page(request: HttpRequest) -> HttpResponse:
    actor_id = request.user.pk
    if not request.user.is_active or actor_id is None:
        return HttpResponse(status=403)
    try:
        projects, operable_project_ids = _project_access(request.user)
    except DjangoPermissionDenied:
        return HttpResponse(
            gettext("Access to private advisories requires project permissions."),
            status=403,
        )
    raw_project_id = (
        request.POST.get("project_id", "") if request.method == "POST"
        else request.GET.get("project_id", "")
    )
    if raw_project_id:
        if not raw_project_id.isdecimal():
            return HttpResponse(gettext("Select an available project."), status=400)
        try:
            project_id = int(raw_project_id)
        except ValueError:
            return HttpResponse(gettext("Select an available project."), status=400)
        selected_project = next((project for project in projects if project.pk == project_id), None)
    else:
        selected_project = projects[0] if projects else None
    if raw_project_id and selected_project is None:
        return HttpResponse(gettext("Project not found."), status=404)
    if request.method == "GET":
        return _render_page(
            request,
            actor_id=actor_id,
            projects=projects,
            operable_project_ids=operable_project_ids,
            selected_project=selected_project,
        )
    if selected_project is None or selected_project.pk not in operable_project_ids:
        return HttpResponse(
            gettext("You do not have permission to modify advisories in this project."), status=403
        )
    raw_advisory_id = request.POST.get("advisory_pk", "")
    if raw_advisory_id:
        if not raw_advisory_id.isdecimal():
            return HttpResponse(gettext("Private advisory not found."), status=404)
        form = PrivateAdvisoryRevisionForm(request.POST)
        if not form.is_valid():
            return _render_page(
                request,
                actor_id=actor_id,
                projects=projects,
                operable_project_ids=operable_project_ids,
                selected_project=selected_project,
                revision_form=form,
                revision_advisory_id=int(raw_advisory_id),
                status_code=400,
            )
        try:
            private_advisories.create_private_advisory_revision(
                actor_id=actor_id,
                project_id=selected_project.pk,
                advisory_pk=int(raw_advisory_id),
                values=form.service_values(),
            )
        except PrivateAdvisory.DoesNotExist:
            return HttpResponse(gettext("Private advisory not found."), status=404)
        except PermissionError:
            return HttpResponse(
                gettext("You do not have permission to modify this advisory."), status=403
            )
        except ValidationError as error:
            messages.error(request, "; ".join(gettext(message) for message in error.messages))
            return _render_page(
                request,
                actor_id=actor_id,
                projects=projects,
                operable_project_ids=operable_project_ids,
                selected_project=selected_project,
                revision_form=form,
                revision_advisory_id=int(raw_advisory_id),
                status_code=400,
            )
        messages.success(request, gettext("New private revision recorded."))
    else:
        form = PrivateAdvisoryCreateForm(request.POST)
        if not form.is_valid():
            return _render_page(
                request,
                actor_id=actor_id,
                projects=projects,
                operable_project_ids=operable_project_ids,
                selected_project=selected_project,
                create_form=form,
                status_code=400,
            )
        values = form.service_values()
        values["project_id"] = selected_project.pk
        try:
            private_advisories.create_private_advisory(
                actor_id=actor_id,
                values=values,
            )
        except PermissionError:
            return HttpResponse(
                gettext("You do not have permission to create advisories in this project."),
                status=403,
            )
        except ValidationError as error:
            messages.error(request, "; ".join(gettext(message) for message in error.messages))
            return _render_page(
                request,
                actor_id=actor_id,
                projects=projects,
                operable_project_ids=operable_project_ids,
                selected_project=selected_project,
                create_form=form,
                status_code=400,
            )
        messages.success(request, gettext("Private advisory created with an initial revision."))
    return redirect(f"/private-advisories/?project_id={selected_project.pk}")
