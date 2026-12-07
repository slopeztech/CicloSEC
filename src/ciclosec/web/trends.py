"""Authenticated project metric snapshot and comparison pages."""

import json
import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import DatabaseError, transaction
from django.db.models import QuerySet
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from ciclosec.assets import metrics
from ciclosec.assets.access import project_ids_for_actor
from ciclosec.assets.models import Project, ProjectMetricSnapshot, ProjectVersion

logger = logging.getLogger(__name__)
SNAPSHOT_PAGE_SIZE = 50


def _project_queryset(actor_id: int) -> QuerySet[Project]:
    project_ids = project_ids_for_actor(actor_id, "read")
    projects = Project.objects.all()
    return projects if project_ids is None else projects.filter(pk__in=project_ids)


def _can_capture(actor_id: int, *, is_staff: bool, is_superuser: bool, project_id: int) -> bool:
    project_ids = project_ids_for_actor(actor_id, "operate")
    if project_ids is None:
        return is_staff or is_superuser
    return project_id in project_ids


def _positive_id(value: str, *, field: str) -> int | None:
    if not value:
        return None
    try:
        parsed = int(value)
    except ValueError:
        raise ValidationError({field: "Provide a valid positive integer."}) from None
    if parsed < 1:
        raise ValidationError({field: "Provide a valid positive integer."})
    return parsed


def _page_offset(value: str) -> int:
    if not value:
        return 0
    try:
        offset = int(value)
    except ValueError:
        raise ValidationError({"offset": "Provide a valid non-negative integer."}) from None
    if offset < 0:
        raise ValidationError({"offset": "Provide a valid non-negative integer."})
    return offset


@never_cache
@login_required
@require_http_methods(["GET", "POST"])
@transaction.atomic
def project_trends(request: HttpRequest) -> HttpResponse:
    """Capture immutable project metrics and compare observed snapshots."""
    actor_id = request.user.pk
    if actor_id is None or not request.user.is_active:
        raise PermissionDenied
    try:
        offset = _page_offset(request.GET.get("offset", ""))
    except ValidationError:
        return HttpResponse("Selecciona un desplazamiento válido.", status=400)
    projects = _project_queryset(actor_id).order_by("name", "pk")
    selected_id_value = (
        request.POST.get("project_id", "")
        if request.method == "POST"
        else request.GET.get("project_id", "")
    )
    try:
        selected_id = _positive_id(selected_id_value, field="project_id")
    except ValidationError:
        return HttpResponse("Selecciona un proyecto válido.", status=400)
    if selected_id is None:
        selected_id = projects.values_list("pk", flat=True).first()
    selected_project = projects.filter(pk=selected_id).first() if selected_id else None
    if selected_id is not None and selected_project is None:
        raise PermissionDenied("Project access is not authorized.")
    if selected_project is None:
        return render(
            request,
            "web/project_trends.html",
            {
                "active_nav": "trends",
                "projects": projects,
                "selected_project": None,
                "snapshots": [],
            },
        )

    version_id_value = (
        request.POST.get("project_version_id", "")
        if request.method == "POST"
        else request.GET.get("project_version_id", "")
    )
    try:
        project_version_id = _positive_id(version_id_value, field="project_version_id")
    except ValidationError:
        return HttpResponse("Selecciona una versión válida.", status=400)
    if (
        project_version_id is not None
        and not ProjectVersion.objects.filter(
            pk=project_version_id,
            project_id=selected_project.pk,
        ).exists()
    ):
        return HttpResponse("La versión no pertenece al proyecto.", status=400)

    can_capture = _can_capture(
        actor_id,
        is_staff=request.user.is_staff,
        is_superuser=request.user.is_superuser,
        project_id=selected_project.pk,
    )
    if request.method == "POST":
        if not can_capture:
            raise PermissionDenied("Project operator access is required.")
        if request.POST.get("confirm") != "on":
            messages.error(request, "Confirma la captura de métricas.")
        else:
            try:
                metrics.capture_project_metric_snapshot(
                    actor_id=actor_id,
                    project_id=selected_project.pk,
                    project_version_id=project_version_id,
                )
            except PermissionError as error:
                raise PermissionDenied(str(error)) from None
            except ValidationError as error:
                messages.error(request, error.messages[0])
            except (DatabaseError, Project.DoesNotExist):
                logger.error("Project metric snapshot could not be captured.")
                return HttpResponse("No se pudo capturar la instantánea.", status=503)
            else:
                messages.success(request, "Instantánea histórica guardada.")
                query = f"?project_id={selected_project.pk}"
                if project_version_id is not None:
                    query += f"&project_version_id={project_version_id}"
                return redirect(f"{request.path}{query}")

    try:
        page = metrics.list_project_metric_snapshots(
            actor_id=actor_id,
            project_id=selected_project.pk,
            project_version_id=project_version_id,
            limit=SNAPSHOT_PAGE_SIZE,
            offset=offset,
        )
    except PermissionError as error:
        raise PermissionDenied(str(error)) from None
    except (DatabaseError, Project.DoesNotExist):
        logger.error("Project metric snapshots are unavailable.")
        return HttpResponse("Las tendencias no están disponibles.", status=503)

    comparison = None
    before_id = request.GET.get("before_id", "")
    after_id = request.GET.get("after_id", "")
    if before_id or after_id:
        try:
            before_snapshot_id = _positive_id(before_id, field="before_id")
            after_snapshot_id = _positive_id(after_id, field="after_id")
            if before_snapshot_id is None or after_snapshot_id is None:
                raise ValidationError("Selecciona dos instantáneas para comparar.")
            comparison = metrics.compare_project_metric_snapshots(
                actor_id=actor_id,
                project_id=selected_project.pk,
                before_id=before_snapshot_id,
                after_id=after_snapshot_id,
            )
        except PermissionError as error:
            raise PermissionDenied(str(error)) from None
        except ProjectMetricSnapshot.DoesNotExist:
            messages.error(request, "No se encontró una de las instantáneas.")
        except Project.DoesNotExist:
            return HttpResponse("Proyecto no encontrado.", status=404)
        except ValidationError as error:
            messages.error(request, error.messages[0])
        except DatabaseError:
            logger.error("Project metric comparison is unavailable.")
            return HttpResponse("No se pudo comparar las instantáneas.", status=503)

    return render(
        request,
        "web/project_trends.html",
        {
            "active_nav": "trends",
            "projects": projects,
            "selected_project": selected_project,
            "versions": selected_project.versions.order_by("name", "pk"),
            "selected_version_id": project_version_id,
            "can_capture": can_capture,
            "snapshots": page["items"],
            "snapshot_total": page["total"],
            "offset": offset,
            "previous_offset": max(offset - SNAPSHOT_PAGE_SIZE, 0) if offset else None,
            "next_offset": (
                offset + SNAPSHOT_PAGE_SIZE if offset + SNAPSHOT_PAGE_SIZE < page["total"] else None
            ),
            "before_id": before_id,
            "after_id": after_id,
            "comparison": comparison,
            "comparison_json": (
                json.dumps(comparison["delta"], indent=2, ensure_ascii=False)
                if comparison is not None
                else ""
            ),
        },
    )
