"""Celery application configuration."""

import os
from datetime import timedelta
from typing import Literal

from celery import Celery
from django.conf import settings

from ciclosec.common.config import CicloSecConfig, duration_seconds

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ciclosec.project.settings")

app = Celery("ciclosec")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
app.conf.imports = (
    "ciclosec.scanners.tasks",
    "ciclosec.intelligence.tasks",
    "ciclosec.inventory.tasks",
    "ciclosec.notifications.tasks",
    "ciclosec.workflows.tasks",
)

schedule_entries: tuple[
    tuple[
        Literal[
            "cisa_kev",
            "osv",
            "github_advisories",
            "nvd",
            "epss",
            "debian_osv",
            "ubuntu_osv",
            "redhat_osv",
            "alpine_osv",
        ],
        str,
        str,
    ],
    ...,
] = (
    ("cisa_kev", "1h", "ciclosec.intelligence.tasks.sync_cisa_kev_task"),
    ("osv", "6h", "ciclosec.intelligence.tasks.sync_osv_task"),
    (
        "github_advisories",
        "6h",
        "ciclosec.intelligence.tasks.sync_github_advisories_task",
    ),
    ("nvd", "6h", "ciclosec.intelligence.tasks.sync_nvd_task"),
    ("epss", "24h", "ciclosec.intelligence.tasks.sync_epss_task"),
    ("debian_osv", "24h", "ciclosec.intelligence.tasks.sync_debian_osv_task"),
    ("ubuntu_osv", "24h", "ciclosec.intelligence.tasks.sync_ubuntu_osv_task"),
    ("redhat_osv", "24h", "ciclosec.intelligence.tasks.sync_redhat_osv_task"),
    ("alpine_osv", "24h", "ciclosec.intelligence.tasks.sync_alpine_osv_task"),
)


def build_beat_schedule(config: CicloSecConfig) -> dict[str, dict[str, object]]:
    schedule: dict[str, dict[str, object]] = {
        "process-scan-schedules": {
            "task": "ciclosec.scanners.tasks.process_scan_schedules_task",
            "schedule": timedelta(minutes=1),
        },
        "recover-sbom-imports": {
            "task": "ciclosec.inventory.tasks.recover_sbom_imports_task",
            "schedule": timedelta(minutes=1),
        },
        "process-notification-outbox": {
            "task": "ciclosec.notifications.tasks.process_notification_outbox_task",
            "schedule": timedelta(minutes=1),
        },
        "monitor-operational-alerts": {
            "task": "ciclosec.notifications.tasks.monitor_operational_alerts_task",
            "schedule": timedelta(minutes=5),
        },
        "cleanup-workflow-reports": {
            "task": "ciclosec.workflows.tasks.cleanup_workflow_reports_task",
            "schedule": timedelta(minutes=1),
        },
        "process-running-workflows": {
            "task": "ciclosec.workflows.tasks.process_running_workflows_task",
            "schedule": timedelta(minutes=1),
        },
        "process-due-workflow-schedules": {
            "task": "ciclosec.workflows.tasks.process_due_workflow_schedules_task",
            "schedule": timedelta(minutes=1),
        },
    }
    for provider, default_interval, task_name in schedule_entries:
        provider_config = config.intelligence.providers.get(provider)
        if provider_config is not None and provider_config.enabled:
            interval = provider_config.refresh_interval or default_interval
            schedule[f"sync-{provider}"] = {
                "task": task_name,
                "schedule": timedelta(seconds=duration_seconds(interval)),
            }
    return schedule


app.conf.beat_schedule = build_beat_schedule(settings.CICLOSEC_CONFIG)
app.conf.beat_scheduler = "ciclosec.project.beat:ConfigurationScheduler"
app.conf.timezone = settings.TIME_ZONE
