"""Periodic workflow execution and report cleanup."""

from celery import shared_task

from ciclosec.workflows.orchestration import process_running_workflows
from ciclosec.workflows.report_actions import cleanup_expired_workflow_reports
from ciclosec.workflows.scheduling import process_due_workflow_schedules


@shared_task(name="ciclosec.workflows.tasks.process_running_workflows_task")  # type: ignore[untyped-decorator]
def process_running_workflows_task() -> int:
    return process_running_workflows()


@shared_task(name="ciclosec.workflows.tasks.cleanup_workflow_reports_task")  # type: ignore[untyped-decorator]
def cleanup_workflow_reports_task() -> int:
    return cleanup_expired_workflow_reports()


@shared_task(name="ciclosec.workflows.tasks.process_due_workflow_schedules_task")  # type: ignore[untyped-decorator]
def process_due_workflow_schedules_task() -> int:
    return process_due_workflow_schedules()
