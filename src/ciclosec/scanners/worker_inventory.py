"""Local worker startup observations; these are not worker liveness signals."""

import logging
import threading
from pathlib import Path
from typing import Any

from celery.signals import worker_ready
from django.db import DatabaseError, close_old_connections

from ciclosec.common.models import WorkerToolObservation
from ciclosec.scanners.adapters import scanner_version, semgrep_version
from ciclosec.scanners.process import ScannerExecutionError

logger = logging.getLogger(__name__)
_EXECUTABLES = {
    "nmap": "nmap",
    "trivy": "trivy",
    "osv_scanner": "osv-scanner",
    "ruff": "ruff",
    "gitleaks": "gitleaks",
    "hadolint": "hadolint",
    "semgrep": "semgrep",
}


def collect_versions() -> dict[str, str | None]:
    """Probe fixed executables without inheriting application credentials."""
    root = Path(__file__).resolve().parent
    result: dict[str, str | None] = {}
    for key, executable in _EXECUTABLES.items():
        try:
            if key == "semgrep":
                result[key] = semgrep_version(root, timeout_seconds=30)
            else:
                result[key] = scanner_version(executable, root, timeout_seconds=4)
        except (ScannerExecutionError, OSError):
            logger.info("Worker version probe unavailable for %s", key)
            result[key] = None
    return result


def _record_versions(worker: str) -> None:
    close_old_connections()
    try:
        versions = collect_versions()
        WorkerToolObservation.objects.create(worker=worker, tools=versions)
    except DatabaseError:
        logger.exception("Could not save worker tool observation")
    finally:
        close_old_connections()


@worker_ready.connect(weak=False)  # type: ignore[untyped-decorator]
def record_worker_startup(sender: Any, **_kwargs: Any) -> None:
    """Observe startup asynchronously without blocking the Celery consumer."""
    hostname = getattr(sender, "hostname", None)
    if not isinstance(hostname, str) or not hostname or len(hostname) > 255:
        logger.error("Cannot record tool versions: worker hostname is unavailable")
        return
    threading.Thread(
        target=_record_versions,
        args=(hostname,),
        name="ciclosec-tool-observation",
        daemon=True,
    ).start()
