"""Project-confidential, versioned security advisory records."""

from __future__ import annotations

import logging
import re
from typing import Any

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction

from ciclosec.assets.access import (
    _lock_access_state,
    project_ids_for_actor,
    project_isolation_enabled,
    require_project_permission,
)
from ciclosec.assets.models import Project
from ciclosec.intelligence.coordination import PUBLICATION_ERRORS
from ciclosec.intelligence.models import (
    PrivateAdvisory,
    PrivateAdvisoryRevision,
    Vulnerability,
)

_ADVISORY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MAX_AFFECTED_VERSIONS = 1000
_MAX_HISTORY = 100
logger = logging.getLogger(__name__)


def _schedule_finding_reevaluation() -> None:
    def dispatch() -> None:
        from ciclosec.findings.tasks import reevaluate_findings_task

        try:
            reevaluate_findings_task.delay()
        except PUBLICATION_ERRORS:
            logger.error("Private advisory reevaluation delivery could not be confirmed")

    transaction.on_commit(dispatch)


def _authorize_project(actor_id: int, project_id: int, *, write: bool) -> bool:
    actor = _lock_access_state(actor_id)
    if project_isolation_enabled():
        require_project_permission(
            actor_id,
            project_id,
            "operate" if write else "read",
        )
        operable_projects = project_ids_for_actor(actor_id, "operate")
        return operable_projects is None or project_id in operable_projects
    if not actor.is_staff and not actor.is_superuser:
        raise PermissionError("An active operator is required for private advisories.")
    return True


def _validate_revision(values: dict[str, Any], *, creating: bool) -> dict[str, Any]:
    advisory_id = values.get("advisory_id")
    if creating and (
        not isinstance(advisory_id, str) or not _ADVISORY_ID.fullmatch(advisory_id)
    ):
        raise ValidationError({"advisory_id": "Use a bounded private advisory identifier."})

    title = values.get("title")
    description = values.get("description", "")
    severity = values.get("severity")
    ecosystem = values.get("ecosystem")
    package_name = values.get("package_name")
    package_purl = values.get("package_purl", "")
    affected_versions = values.get("affected_versions", [])
    affected_scope_complete = values.get("affected_scope_complete", False)
    fixed_version = values.get("fixed_version", "")
    status = values.get("status", PrivateAdvisoryRevision.Status.DRAFT)
    reason = values.get("change_reason")

    if not isinstance(title, str) or not title.strip() or len(title.strip()) > 512:
        raise ValidationError({
            "title": "Title must be a non-empty string of at most 512 characters."
        })
    if not isinstance(description, str) or len(description) > 12000:
        raise ValidationError({"description": "Description must not exceed 12000 characters."})
    if severity not in PrivateAdvisoryRevision.Severity.values:
        raise ValidationError({"severity": "Unsupported severity."})
    if not isinstance(ecosystem, str) or not ecosystem.strip() or len(ecosystem.strip()) > 128:
        raise ValidationError({"ecosystem": "Provide a bounded package ecosystem."})
    if (
        not isinstance(package_name, str)
        or not package_name.strip()
        or len(package_name.strip()) > 512
    ):
        raise ValidationError({"package_name": "Provide a bounded package name."})
    if not isinstance(package_purl, str) or len(package_purl) > 2048:
        raise ValidationError({"package_purl": "Package URL must not exceed 2048 characters."})
    if (
        not isinstance(affected_versions, list)
        or len(affected_versions) > _MAX_AFFECTED_VERSIONS
        or any(
            not isinstance(version, str) or not version.strip() or len(version) > 512
            for version in affected_versions
        )
    ):
        raise ValidationError({"affected_versions": "Provide at most 1000 bounded versions."})
    if type(affected_scope_complete) is not bool:
        raise ValidationError({"affected_scope_complete": "Use a boolean scope-completeness flag."})
    if affected_scope_complete and not affected_versions:
        raise ValidationError({
            "affected_versions": "A complete version scope must list at least one affected version."
        })
    if not isinstance(fixed_version, str) or len(fixed_version) > 512:
        raise ValidationError({"fixed_version": "Fixed version must not exceed 512 characters."})
    if status not in PrivateAdvisoryRevision.Status.values:
        raise ValidationError({"status": "Unsupported advisory status."})
    if not isinstance(reason, str) or len(reason.strip()) < 8 or len(reason) > 2000:
        raise ValidationError({"change_reason": "Provide a reason of 8 to 2000 characters."})

    related_vulnerability_id = values.get("related_vulnerability_id")
    if related_vulnerability_id is not None and (
        type(related_vulnerability_id) is not int or related_vulnerability_id < 1
    ):
        raise ValidationError({"related_vulnerability_id": "Invalid public vulnerability ID."})
    related_vulnerability = None
    if related_vulnerability_id is not None:
        related_vulnerability = Vulnerability.objects.filter(
            pk=related_vulnerability_id
        ).first()
        if related_vulnerability is None:
            raise ValidationError({"related_vulnerability_id": "Public vulnerability not found."})

    return {
        "title": title.strip(),
        "description": description,
        "severity": severity,
        "ecosystem": ecosystem.strip(),
        "package_name": package_name.strip(),
        "package_purl": package_purl,
        "affected_versions": sorted(set(affected_versions)),
        "affected_scope_complete": affected_scope_complete,
        "fixed_version": fixed_version,
        "status": status,
        "related_vulnerability": related_vulnerability,
        "change_reason": reason.strip(),
    }


def _revision_record(revision: PrivateAdvisoryRevision) -> dict[str, Any]:
    return {
        "version": revision.version,
        "action": revision.action,
        "status": revision.status,
        "title": revision.title,
        "description": revision.description,
        "severity": revision.severity,
        "ecosystem": revision.ecosystem,
        "package_name": revision.package_name,
        "package_purl": revision.package_purl,
        "affected_versions": revision.affected_versions,
        "affected_scope_complete": revision.affected_scope_complete,
        "fixed_version": revision.fixed_version,
        "related_vulnerability_id": revision.related_vulnerability_id,
        "change_reason": revision.change_reason,
        "created_by_id": revision.created_by_id,
        "created_at": revision.created_at,
    }


def _advisory_record(
    advisory: PrivateAdvisory,
    *,
    can_manage: bool,
    include_history: bool = False,
) -> dict[str, Any] | None:
    revisions = advisory.revisions.order_by("-version")
    if not can_manage:
        revisions = revisions.filter(status=PrivateAdvisoryRevision.Status.PUBLISHED)
    current_revision = revisions.first()
    if current_revision is None:
        return None
    result: dict[str, Any] = {
        "id": advisory.pk,
        "project_id": advisory.project_id,
        "advisory_id": advisory.advisory_id,
        "created_at": advisory.created_at,
        "updated_at": advisory.updated_at,
        "current_revision": _revision_record(current_revision),
    }
    if include_history:
        result["total_revisions"] = revisions.count()
        history = list(revisions[:_MAX_HISTORY])
        history.reverse()
        result["revisions"] = [_revision_record(revision) for revision in history]
    return result


@transaction.atomic
def list_private_advisories(
    *,
    actor_id: int,
    project_id: int,
    limit: int = 50,
    offset: int = 0,
    include_history: bool = False,
) -> dict[str, Any]:
    if not 1 <= limit <= 100 or offset < 0:
        raise ValidationError({"limit": "Limit must be 1–100 and offset must be non-negative."})
    can_manage = _authorize_project(actor_id, project_id, write=False)
    if not Project.objects.filter(pk=project_id).exists():
        raise Project.DoesNotExist
    queryset = PrivateAdvisory.objects.filter(project_id=project_id).order_by(
        "advisory_id", "pk"
    )
    if not can_manage:
        queryset = queryset.filter(
            revisions__status=PrivateAdvisoryRevision.Status.PUBLISHED
        ).distinct()
    total = queryset.count()
    items = [
        item
        for advisory in queryset[offset : offset + limit]
        if (
            item := _advisory_record(
                advisory,
                can_manage=can_manage,
                include_history=include_history,
            )
        )
        is not None
    ]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@transaction.atomic
def get_private_advisory(
    *,
    actor_id: int,
    project_id: int,
    advisory_pk: int,
) -> dict[str, Any]:
    can_manage = _authorize_project(actor_id, project_id, write=False)
    advisory = (
        PrivateAdvisory.objects.filter(pk=advisory_pk, project_id=project_id)
        .select_related("project")
        .first()
    )
    if advisory is None:
        raise PrivateAdvisory.DoesNotExist
    result = _advisory_record(advisory, can_manage=can_manage, include_history=True)
    if result is None:
        raise PrivateAdvisory.DoesNotExist
    return result


@transaction.atomic
def create_private_advisory(*, actor_id: int, values: dict[str, Any]) -> dict[str, Any]:
    project_id = values.get("project_id")
    if type(project_id) is not int or project_id < 1:
        raise ValidationError({"project_id": "A valid project ID is required."})
    _authorize_project(actor_id, project_id, write=True)
    project = Project.objects.filter(pk=project_id).first()
    if project is None:
        raise ValidationError({"project_id": "Project not found."})
    revision_values = _validate_revision(values, creating=True)
    if revision_values["status"] == PrivateAdvisoryRevision.Status.WITHDRAWN:
        raise ValidationError({"status": "A private advisory cannot start as withdrawn."})
    try:
        with transaction.atomic():
            advisory = PrivateAdvisory.objects.create(
                project=project,
                advisory_id=values["advisory_id"],
            )
    except IntegrityError:
        raise ValidationError({"advisory_id": "This ID already exists in the project."}) from None
    revision = PrivateAdvisoryRevision.objects.create(
        advisory=advisory,
        version=1,
        action=PrivateAdvisoryRevision.Action.CREATED,
        created_by_id=actor_id,
        **revision_values,
    )
    advisory.updated_at = revision.created_at
    advisory.save(update_fields=["updated_at"])
    if revision.status == PrivateAdvisoryRevision.Status.PUBLISHED:
        _schedule_finding_reevaluation()
    result = _advisory_record(advisory, can_manage=True)
    assert result is not None
    return result


@transaction.atomic
def create_private_advisory_revision(
    *,
    actor_id: int,
    project_id: int,
    advisory_pk: int,
    values: dict[str, Any],
) -> dict[str, Any]:
    _authorize_project(actor_id, project_id, write=True)
    advisory = (
        PrivateAdvisory.objects.select_for_update()
        .filter(pk=advisory_pk, project_id=project_id)
        .first()
    )
    if advisory is None:
        raise PrivateAdvisory.DoesNotExist
    previous = advisory.revisions.order_by("-version").first()
    if previous is None:
        raise PrivateAdvisory.DoesNotExist
    if previous.status == PrivateAdvisoryRevision.Status.WITHDRAWN:
        raise ValidationError({"status": "Withdrawn advisories cannot be revised."})
    revision_values = _validate_revision(values, creating=False)
    if previous.status == PrivateAdvisoryRevision.Status.DRAFT and revision_values[
        "status"
    ] == PrivateAdvisoryRevision.Status.WITHDRAWN:
        raise ValidationError({"status": "A draft advisory cannot be withdrawn."})
    if previous.status == PrivateAdvisoryRevision.Status.PUBLISHED and revision_values[
        "status"
    ] == PrivateAdvisoryRevision.Status.DRAFT:
        raise ValidationError({"status": "A published advisory cannot return to draft."})
    action = (
        PrivateAdvisoryRevision.Action.WITHDRAWN
        if revision_values["status"] == PrivateAdvisoryRevision.Status.WITHDRAWN
        else PrivateAdvisoryRevision.Action.PUBLISHED
        if previous.status == PrivateAdvisoryRevision.Status.DRAFT
        and revision_values["status"] == PrivateAdvisoryRevision.Status.PUBLISHED
        else PrivateAdvisoryRevision.Action.REVISED
    )
    revision = PrivateAdvisoryRevision.objects.create(
        advisory=advisory,
        version=previous.version + 1,
        action=action,
        created_by_id=actor_id,
        **revision_values,
    )
    advisory.save(update_fields=["updated_at"])
    if revision.status in {
        PrivateAdvisoryRevision.Status.PUBLISHED,
        PrivateAdvisoryRevision.Status.WITHDRAWN,
    }:
        _schedule_finding_reevaluation()
    result = _advisory_record(advisory, can_manage=True)
    assert result is not None
    return result
