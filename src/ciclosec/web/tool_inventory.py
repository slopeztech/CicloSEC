"""Scanner inventory and explicit, bounded release checks."""

import http.client
import json
import logging
import platform
import re
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.access import visible_scans
from ciclosec.common.models import ToolReleaseCheck, WorkerToolObservation
from ciclosec.common.settings_service import get_effective_config

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Tool:
    key: str
    name: str
    repository: str = ""
    option: str = ""


TOOLS = (
    Tool("nmap", "Nmap"),
    Tool("trivy", "Trivy", "aquasecurity/trivy"),
    Tool("osv_scanner", "OSV-Scanner", "google/osv-scanner"),
    Tool("ruff", "Ruff", "astral-sh/ruff", "enable_ruff"),
    Tool("semgrep", "Semgrep", "semgrep/semgrep", "enable_semgrep"),
    Tool("gitleaks", "Gitleaks", "gitleaks/gitleaks", "enable_gitleaks"),
    Tool("hadolint", "Hadolint", "hadolint/hadolint", "enable_hadolint"),
    Tool("checkov", "Checkov", "bridgecrewio/checkov", "enable_checkov"),
    Tool("spectral", "Spectral", "stoplightio/spectral"),
    Tool("web_posture", "Web posture"),
)
TOOLS_BY_KEY = {tool.key: tool for tool in TOOLS}
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}\Z")


def inventory(actor_id: int, *, include_workers: bool = False) -> list[dict[str, Any]]:
    """Return configured tools and the most recent visible historical evidence."""
    config = get_effective_config().scanning.execution
    checks = {
        tool.key: ToolReleaseCheck.objects.filter(tool=tool.key).first()
        for tool in TOOLS if tool.repository
    }

    history: dict[str, dict[str, Any]] = {}
    observations = (
        list(WorkerToolObservation.objects.order_by("-observed_at", "-id")[:20])
        if include_workers else []
    )
    scans = visible_scans(actor_id).filter(finished_at__isnull=False).order_by(
        "-finished_at", "-id"
    )[:200]
    for scan in scans:
        metadata = scan.metadata if isinstance(scan.metadata, dict) else {}
        executions = metadata.get("scanner_executions")
        if isinstance(executions, dict):
            for key, execution in executions.items():
                if key in TOOLS_BY_KEY and key not in history and isinstance(execution, dict):
                    observed = execution.get("version")
                    history[key] = {
                        "version": observed if isinstance(observed, str) else "",
                        "date": scan.finished_at,
                    }
        if scan.scanner_name == "tcp-inventory" and "nmap" not in history:
            history["nmap"] = {"version": scan.scanner_version, "date": scan.finished_at}
        if scan.scanner_name == "web-posture" and "web_posture" not in history:
            history["web_posture"] = {"version": scan.scanner_version, "date": scan.finished_at}

    return [
        {
            "tool": tool,
            "enabled": getattr(config, tool.option) if tool.option else None,
            "history": history.get(tool.key),
            "check": checks.get(tool.key),
            "workers": [
                {
                    "name": observation.worker,
                    "date": observation.observed_at,
                    "version": (
                        observation.tools.get(tool.key)
                        if isinstance(observation.tools, dict)
                        and isinstance(observation.tools.get(tool.key), str)
                        else None
                    ),
                }
                for observation in observations
                if isinstance(observation.tools, dict) and tool.key in observation.tools
            ],
        }
        for tool in TOOLS
    ]


def infrastructure() -> list[dict[str, str]]:
    """Report only versions available in this web process, not remote services."""
    result = [{"name": "Python", "version": platform.python_version()}]
    for package, label in (("celery", "Celery"),):
        try:
            installed = version(package)
        except PackageNotFoundError:
            installed = ""
        result.append({"name": label, "version": installed})
    return result


def _latest_release(repository: str) -> str:
    connection = http.client.HTTPSConnection("api.github.com", timeout=6)
    try:
        connection.request(
            "GET",
            f"/repos/{repository}/releases/latest",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "CicloSec"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"release source returned HTTP {response.status}")
        payload = response.read(131073)
        if len(payload) > 131072:
            raise ValueError("release response exceeds size limit")
        data = json.loads(payload)
        tag = data.get("tag_name") if isinstance(data, dict) else None
        if not isinstance(tag, str) or not _VERSION.fullmatch(tag):
            raise ValueError("release response has an invalid tag")
        return tag
    finally:
        connection.close()


def check_release(*, actor_id: int, key: str) -> ToolReleaseCheck:
    tool = TOOLS_BY_KEY.get(key)
    if tool is None or not tool.repository:
        raise ValueError("unsupported tool")
    source = f"https://github.com/{tool.repository}/releases"
    with transaction.atomic():
        actor = get_user_model().objects.select_for_update().filter(
            pk=actor_id, is_active=True, is_superuser=True
        ).first()
        if actor is None:
            raise PermissionDenied
        check = ToolReleaseCheck.objects.create(actor=actor, tool=key, source=source)

    try:
        release = _latest_release(tool.repository)
    except (OSError, http.client.HTTPException, UnicodeDecodeError, ValueError):
        logger.warning("Release lookup failed for %s", key)
        check.status = "failed"
    else:
        check.status = "succeeded"
        check.version = release
    check.finished_at = timezone.now()
    check.save(update_fields=["status", "version", "finished_at"])
    return check
