"""Superuser UI for projects, versions, tags, and project access grants."""

import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import DatabaseError
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext, gettext_noop
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from ciclosec.assets import portfolio as portfolio_services
from ciclosec.assets.models import (
    Asset,
    Project,
    ProjectGroupGrant,
    ProjectTag,
    ProjectVersion,
)
from ciclosec.scans.models import ScanRun
from ciclosec.web.forms import (
    AssetProjectAssignmentForm,
    ProjectForm,
    ProjectGrantForm,
    ProjectTagAssignmentForm,
    ProjectTagForm,
    ProjectVersionCreateForm,
    ProjectVersionUpdateForm,
    ScanVersionAssignmentForm,
)

logger = logging.getLogger(__name__)

_VALIDATION_MESSAGES = frozenset((
    gettext_noop("A project name is required."),
    gettext_noop("An archived project cannot be a parent."),
    gettext_noop("Project hierarchy cannot contain cycles."),
    gettext_noop("An archived project cannot receive new versions."),
    gettext_noop("A version of an archived project cannot be active."),
    gettext_noop("Remove the tag from all projects before deleting it."),
    gettext_noop("Project hierarchy contains a cycle."),
    gettext_noop("The project is archived."),
    gettext_noop("An asset with scan history cannot be moved."),
    gettext_noop("The project or version is archived."),
    gettext_noop("The version must belong to the asset's project."),
    gettext_noop("A classified scan cannot be reassigned."),
))
_VALIDATION_FIELDS = {
    "name": gettext_noop("Name"),
    "parent": gettext_noop("Parent project"),
    "project": gettext_noop("Project"),
    "archived": gettext_noop("Archived"),
    "tag": gettext_noop("Tag"),
    "version": gettext_noop("Version"),
}


def _validation_details(error: ValidationError) -> str:
    def translate_message(message: str) -> str:
        return gettext(message) if message in _VALIDATION_MESSAGES else message

    if hasattr(error, "message_dict"):
        return "; ".join(
            f"{gettext(_VALIDATION_FIELDS[field]) if field in _VALIDATION_FIELDS else field}: "
            + ", ".join(translate_message(message) for message in messages_for_field)
            for field, messages_for_field in error.message_dict.items()
        )
    return "; ".join(translate_message(message) for message in error.messages)


def _actor_id(request: HttpRequest) -> int:
    if not request.user.is_active or not request.user.is_superuser or request.user.pk is None:
        raise PermissionDenied
    return request.user.pk


def _form_message(form: ProjectForm | ProjectVersionCreateForm | ProjectVersionUpdateForm
                  | ProjectTagForm | ProjectTagAssignmentForm | ProjectGrantForm
                  | AssetProjectAssignmentForm | ScanVersionAssignmentForm) -> str:
    return form.errors.as_text().replace("* ", "").strip()


def _portfolio_context() -> dict[str, object]:
    projects = Project.objects.prefetch_related(
        "versions", "tags", "group_grants__group"
    ).order_by("name", "pk")
    rows = []
    for project in projects:
        rows.append({
            "project": project,
            "edit_form": ProjectForm(instance=project),
            "version_form": ProjectVersionCreateForm(initial={"project": project.pk}),
            "tag_form": ProjectTagAssignmentForm(initial={"project": project.pk}),
            "grant_form": ProjectGrantForm(initial={"project": project.pk}),
            "version_rows": [
                {"version": version, "form": ProjectVersionUpdateForm(instance=version)}
                for version in project.versions.all()
            ],
            "grants": project.group_grants.all(),
        })
    scans = (
        ScanRun.objects.select_related("asset")
        .filter(asset__project__isnull=False, project_version__isnull=True)
        .order_by("-created_at", "-pk")[:50]
    )
    scan_rows = [
        {"scan": scan, "form": ScanVersionAssignmentForm(scan=scan)} for scan in scans
    ]
    return {
        "active_nav": "portfolio",
        "project_rows": rows,
        "project_form": ProjectForm(),
        "tag_rows": [
            {"tag": tag, "form": ProjectTagForm(instance=tag)}
            for tag in ProjectTag.objects.order_by("name", "pk")
        ],
        "assets": Asset.objects.select_related("project").order_by("name", "pk"),
        "asset_form": AssetProjectAssignmentForm(),
        "tag_form": ProjectTagForm(),
        "scan_rows": scan_rows,
    }


def _confirm(request: HttpRequest) -> bool:
    return request.POST.get("confirm") == "on"


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
def portfolio(request: HttpRequest) -> HttpResponse:
    if request.method == "GET":
        _actor_id(request)
        return render(request, "web/portfolio.html", _portfolio_context())

    actor_id = _actor_id(request)
    action = request.POST.get("action", "")
    try:
        if action in {"create_project", "update_project"}:
            project = None
            project_id = None
            if action == "update_project":
                project_id = int(request.POST.get("project_id", ""))
                project = get_object_or_404(Project, pk=project_id)
            project_form = ProjectForm(request.POST, instance=project)
            if not project_form.is_valid():
                messages.error(
                    request, gettext("Check the project: %(details)s")
                    % {"details": _form_message(project_form)}
                )
                return redirect("portfolio")
            parent = project_form.cleaned_data["parent"]
            portfolio_services.save_project(
                actor_id=actor_id,
                project_id=project_id,
                name=project_form.cleaned_data["name"],
                parent_id=parent.pk if parent is not None else None,
                archived=project_form.cleaned_data["archived"],
                channel="UI",
            )
        elif action == "create_version":
            version_form = ProjectVersionCreateForm(request.POST)
            if not version_form.is_valid():
                messages.error(
                    request, gettext("Check the version: %(details)s")
                    % {"details": _form_message(version_form)}
                )
                return redirect("portfolio")
            portfolio_services.create_project_version(
                actor_id=actor_id,
                project_id=version_form.cleaned_data["project"].pk,
                name=version_form.cleaned_data["name"],
                channel="UI",
            )
        elif action == "update_version":
            version = get_object_or_404(
                ProjectVersion.objects.select_related("project"),
                pk=int(request.POST.get("version_id", "")),
            )
            version_update_form = ProjectVersionUpdateForm(request.POST, instance=version)
            if not version_update_form.is_valid():
                messages.error(
                    request, gettext("Check the version: %(details)s")
                    % {"details": _form_message(version_update_form)}
                )
                return redirect("portfolio")
            portfolio_services.update_project_version(
                actor_id=actor_id,
                project_id=version.project_id,
                version_id=version.pk,
                name=version_update_form.cleaned_data["name"],
                archived=version_update_form.cleaned_data["archived"],
                channel="UI",
            )
        elif action in {"create_tag", "update_tag"}:
            tag = None
            tag_id = None
            if action == "update_tag":
                tag_id = int(request.POST.get("tag_id", ""))
                tag = get_object_or_404(ProjectTag, pk=tag_id)
            tag_form = ProjectTagForm(request.POST, instance=tag)
            if not tag_form.is_valid():
                messages.error(
                    request, gettext("Check the tag: %(details)s")
                    % {"details": _form_message(tag_form)}
                )
                return redirect("portfolio")
            portfolio_services.save_tag(
                actor_id=actor_id,
                name=tag_form.cleaned_data["name"],
                tag_id=tag_id,
                channel="UI",
            )
        elif action == "delete_tag":
            if not _confirm(request):
                messages.error(request, gettext("Confirm deletion of the tag."))
                return redirect("portfolio")
            portfolio_services.delete_tag(
                actor_id=actor_id, tag_id=int(request.POST.get("tag_id", "")), channel="UI"
            )
        elif action == "set_tag":
            assignment_form = ProjectTagAssignmentForm(request.POST)
            if not assignment_form.is_valid():
                messages.error(
                    request, gettext("Check the assignment: %(details)s")
                    % {"details": _form_message(assignment_form)}
                )
                return redirect("portfolio")
            portfolio_services.set_project_tag(
                actor_id=actor_id,
                project_id=assignment_form.cleaned_data["project"].pk,
                tag_id=assignment_form.cleaned_data["tag"].pk,
                present=assignment_form.cleaned_data["present"],
                channel="UI",
            )
        elif action == "save_grant":
            grant_form = ProjectGrantForm(request.POST)
            if not grant_form.is_valid():
                messages.error(
                    request, gettext("Check the permissions: %(details)s")
                    % {"details": _form_message(grant_form)}
                )
                return redirect("portfolio")
            portfolio_services.set_group_grant(
                actor_id=actor_id,
                project_id=grant_form.cleaned_data["project"].pk,
                group_id=grant_form.cleaned_data["group"].pk,
                can_read=grant_form.cleaned_data["can_read"],
                can_operate=grant_form.cleaned_data["can_operate"],
                can_export_sbom=grant_form.cleaned_data["can_export_sbom"],
                can_export_vex=grant_form.cleaned_data["can_export_vex"],
                channel="UI",
            )
        elif action == "remove_grant":
            if not _confirm(request):
                messages.error(request, gettext("Confirm removal of the permission."))
                return redirect("portfolio")
            portfolio_services.remove_group_grant(
                actor_id=actor_id,
                project_id=int(request.POST.get("project_id", "")),
                group_id=int(request.POST.get("group_id", "")),
                channel="UI",
            )
        elif action == "assign_asset":
            asset_form = AssetProjectAssignmentForm(request.POST)
            if not asset_form.is_valid():
                messages.error(
                    request, gettext("Check the assignment: %(details)s")
                    % {"details": _form_message(asset_form)}
                )
                return redirect("portfolio")
            portfolio_services.assign_asset_project(
                actor_id=actor_id,
                asset_id=asset_form.cleaned_data["asset"].pk,
                project_id=asset_form.cleaned_data["project"].pk,
                channel="UI",
            )
        elif action == "assign_scan_version":
            scan_id = int(request.POST.get("scan_id", ""))
            scan = get_object_or_404(ScanRun.objects.select_related("asset"), pk=scan_id)
            scan_form = ScanVersionAssignmentForm(request.POST, scan=scan)
            if not scan_form.is_valid():
                messages.error(
                    request, gettext("Check the classification: %(details)s")
                    % {"details": _form_message(scan_form)}
                )
                return redirect("portfolio")
            portfolio_services.assign_scan_version(
                actor_id=actor_id,
                scan_id=scan.pk,
                version_id=scan_form.cleaned_data["version"].pk,
                channel="UI",
            )
        else:
            return HttpResponse(gettext("Portfolio operation unavailable."), status=400)
    except (Project.DoesNotExist, ProjectVersion.DoesNotExist, ProjectTag.DoesNotExist,
            ProjectGroupGrant.DoesNotExist, Asset.DoesNotExist, ScanRun.DoesNotExist):
        messages.error(request, gettext("The portfolio resource no longer exists."))
        return redirect("portfolio")
    except ValidationError as error:
        messages.error(
            request, gettext("The change was not saved: %(details)s")
            % {"details": _validation_details(error)}
        )
        return redirect("portfolio")
    except (TypeError, ValueError):
        return HttpResponse(gettext("Invalid portfolio identifier."), status=400)
    except DatabaseError:
        logger.exception("Portfolio administration storage is unavailable.")
        return HttpResponse(gettext("The portfolio is unavailable."), status=503)
    messages.success(request, gettext("Portfolio change saved and audited."))
    return redirect("portfolio")
