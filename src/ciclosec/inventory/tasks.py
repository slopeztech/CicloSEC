"""Background processing and recovery for SBOM imports."""

from celery import shared_task
from django.db.models import Q
from django.utils import timezone

from ciclosec.findings.tasks import reevaluate_findings_task
from ciclosec.inventory.imports import process_import
from ciclosec.inventory.models import SBOMImport


@shared_task(name="ciclosec.inventory.tasks.process_sbom_import_task", acks_late=True)  # type: ignore[untyped-decorator]
def process_sbom_import_task(import_id: int) -> None:
    process_import(import_id)
    if SBOMImport.objects.filter(pk=import_id, status=SBOMImport.Status.SUCCEEDED).exists():
        reevaluate_findings_task.delay()


@shared_task(name="ciclosec.inventory.tasks.recover_sbom_imports_task")  # type: ignore[untyped-decorator]
def recover_sbom_imports_task() -> None:
    due = SBOMImport.objects.filter(
        Q(status=SBOMImport.Status.ACCEPTED)
        | Q(status=SBOMImport.Status.PROCESSING, lease_until__lte=timezone.now())
    ).order_by("created_at", "pk").values_list("pk", flat=True)[:20]
    for import_id in due:
        process_sbom_import_task.delay(import_id)
