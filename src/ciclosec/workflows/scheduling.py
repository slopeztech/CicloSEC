"""Bounded recurring workflow execution."""

from datetime import datetime, timedelta

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.workflows.execution import create_run
from ciclosec.workflows.models import Workflow, WorkflowRun

MAX_SCHEDULE_BATCH = 50


def _advance_schedule(workflow: Workflow, now: datetime, status: str) -> None:
    interval = workflow.schedule_interval_minutes
    if interval is None:
        return
    workflow.next_scheduled_at = now + timedelta(minutes=interval)
    workflow.last_schedule_status = status
    workflow.save(
        update_fields=["next_scheduled_at", "last_schedule_status", "updated_at"]
    )


@transaction.atomic
def process_due_workflow_schedules(limit: int = MAX_SCHEDULE_BATCH) -> int:
    """Run at most one due occurrence per workflow; skipped periods are not replayed."""
    if type(limit) is not int or not 1 <= limit <= MAX_SCHEDULE_BATCH:
        raise ValueError(f"Schedule batch size must be from 1 to {MAX_SCHEDULE_BATCH}.")
    now = timezone.now()
    workflow_ids = list(
        Workflow.objects.filter(
            schedule_interval_minutes__isnull=False,
            next_scheduled_at__lte=now,
        )
        .order_by("next_scheduled_at", "pk")
        .values_list("pk", flat=True)[:limit]
    )
    created = 0
    for workflow_id in workflow_ids:
        owner_id = (
            Workflow.objects.filter(pk=workflow_id)
            .values_list("created_by_id", flat=True)
            .first()
        )
        if owner_id is None:
            continue
        try:
            _lock_administrator(owner_id)
        except PermissionDenied:
            workflow = Workflow.objects.select_for_update().filter(pk=workflow_id).first()
            if (
                workflow is not None
                and workflow.next_scheduled_at is not None
                and workflow.next_scheduled_at <= now
            ):
                _advance_schedule(workflow, now, "owner_unavailable")
            continue

        workflow = (
            Workflow.objects.select_for_update()
            .select_related("project")
            .filter(pk=workflow_id)
            .first()
        )
        if (
            workflow is None
            or workflow.schedule_interval_minutes is None
            or workflow.next_scheduled_at is None
            or workflow.next_scheduled_at > now
        ):
            continue
        if workflow.project.archived:
            _advance_schedule(workflow, now, "project_archived")
            continue
        if WorkflowRun.objects.filter(
            version__workflow=workflow,
            status=WorkflowRun.Status.RUNNING,
        ).exists():
            _advance_schedule(workflow, now, "overlap_skipped")
            continue
        try:
            create_run(
                actor_id=owner_id,
                workflow_id=workflow.pk,
                channel="scheduled",
                version_number=workflow.schedule_revision,
            )
        except (PermissionDenied, ValidationError):
            _advance_schedule(workflow, now, "workflow_unavailable")
            continue
        _advance_schedule(workflow, now, "scheduled")
        created += 1
    return created
