"""Local MCP server for queries and explicitly enabled operator actions."""

from __future__ import annotations

import base64
import logging
import os
from collections.abc import Callable
from datetime import datetime
from functools import wraps
from typing import Annotated, Literal

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ciclosec.project.settings")

import django
from django.apps import apps

if not apps.ready:
    django.setup()

from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.models import AbstractBaseUser
from django.core.exceptions import PermissionDenied
from django.db import DatabaseError, connection, transaction
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import (
    BlobResourceContents,
    CallToolResult,
    EmbeddedResource,
    TextResourceContents,
    ToolAnnotations,
)
from pydantic import Field, StrictBool, StrictInt

from ciclosec.assets import services as asset_services
from ciclosec.common.config import ConfigurationError, McpConfig
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission
from ciclosec.findings import services as finding_services
from ciclosec.intelligence.manual_sync_service import (
    ManualSyncUnavailable,
    get_manual_sync_status,
    request_manual_sync,
)
from ciclosec.intelligence.models import AdvisoryRecord, ManualSyncAuditEntry
from ciclosec.intelligence.services import get_source_freshness
from ciclosec.inventory import services as inventory_services
from ciclosec.mcp.schemas import (
    AssetCoverage,
    AssetPage,
    ComponentPage,
    FindingDecisionResult,
    FindingPage,
    ManualSyncResult,
    ScanRequestResult,
    ScanRunPage,
    SourceFreshnessResult,
    SourceFreshnessSummary,
)
from ciclosec.scans import services as scan_services
from ciclosec.scans.models import ReportAuditEntry
from ciclosec.scans.report_renderers import FORMATS, ReportFormat, render_report
from ciclosec.scans.reports import ReportError, build_report

logger = logging.getLogger(__name__)

def _close_idle_connection[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    @wraps(func)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        finally:
            if not connection.in_atomic_block:
                connection.close()

    return wrapped


server = MCPServer(
    "CicloSec",
    version="0.1.0",
    instructions=(
        "Local access to registered assets, SBOM components, scan history, findings, "
        "coverage, and intelligence freshness. Explicitly enabled, administrator-"
        "authenticated tools can request intelligence synchronization, a scan "
        "of a registered asset, or an audited report."
    ),
)
_READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
_INTELLIGENCE_WRITE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)
_FINDING_DECISION_WRITE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_REPORT_WRITE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)
PageLimit = Annotated[int, Field(ge=1, le=100, description="Maximum records to return.")]
PageOffset = Annotated[int, Field(ge=0, description="Number of records to skip.")]
AssetId = Annotated[int, Field(gt=0, description="Registered asset identifier.")]
ScanRequestAssetId = Annotated[StrictInt, Field(gt=0, description="Registered asset identifier.")]
ScanRunId = Annotated[int, Field(gt=0, description="Scan run identifier for the asset.")]
FindingId = Annotated[int, Field(gt=0, description="Persisted finding identifier.")]
ReportId = Annotated[StrictInt, Field(gt=0, le=2**63 - 1)]
FindingDecisionStatus = Literal[
    "open",
    "assigned",
    "accepted_risk",
    "false_positive",
    "closed",
]
AffectedStatus = Literal[
    "confirmed",
    "potential",
    "not_affected",
    "not_applicable",
    "pending_verification",
]


def _mcp_config() -> McpConfig:
    try:
        return get_effective_config().mcp
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP configuration storage or its contents are unavailable.")
        raise RuntimeError("MCP configuration is unavailable.") from None


def _intelligence_operator() -> AbstractBaseUser:
    if not _mcp_config().allow_intelligence_sync:
        raise PermissionError("MCP intelligence synchronization is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


def _finding_decision_operator() -> AbstractBaseUser:
    if not _mcp_config().allow_finding_decisions:
        raise PermissionError("MCP human finding decisions are disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


def _scan_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_run_scan:
        raise PermissionError("MCP scan requests are disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


def _report_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_report_generation:
        raise PermissionError("MCP report generation is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


@server.tool(annotations=_REPORT_WRITE, structured_output=False)
@_close_idle_connection
def generate_report(
    format: ReportFormat,
    scan_id: ReportId | None = None,
    asset_id: ReportId | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    affected_status: AffectedStatus | None = None,
) -> CallToolResult:
    """Generate an audited report for one scan or an asset and optional period."""
    try:
        operator = _report_operator()
        report = build_report(
            scan_id=scan_id, asset_id=asset_id, start=start, end=end,
            affected_status=affected_status,
        )
        content = render_report(report, format)
        # Bound both the embedded representation and the structured response.
        render_report(report, "json")
        mime, extension = FORMATS[format]
        uri = f"urn:ciclosec:report:{extension}"
        resource: BlobResourceContents | TextResourceContents
        if format in {"pdf", "xlsx"}:
            resource = BlobResourceContents(
                uri=uri, mime_type=mime, blob=base64.b64encode(content).decode("ascii")
            )
        else:
            resource = TextResourceContents(
                uri=uri, mime_type=mime, text=content.decode("utf-8")
            )
        result = CallToolResult(
            content=[EmbeddedResource(resource=resource)],
            structured_content=report.model_dump(mode="json"),
        )
        with transaction.atomic():
            lock_mcp_permission("allow_report_generation")
            if not get_effective_config().mcp.enabled:
                raise PermissionDenied("MCP is disabled.")
            if not get_user_model().objects.select_for_update().filter(
                pk=operator.pk, is_active=True, is_staff=True
            ).exists():
                raise PermissionDenied("MCP administrator authorization was revoked.")
            ReportAuditEntry.objects.create(
                actor_id=operator.pk, asset_id_value=report.scope.asset_id,
                scan_id_value=report.scope.scan_id, start=report.scope.start,
                end=report.scope.end, affected_status=affected_status or "", format=format,
            )
        return result
    except ReportError as error:
        raise ToolError(str(error)) from None
    except (PermissionError, PermissionDenied):
        raise ToolError("MCP report authorization is required and must remain enabled.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP report generation or auditing is unavailable.")
        raise ToolError("MCP report generation is unavailable.") from None


@server.tool(annotations=_READ_ONLY)
def list_assets(limit: PageLimit = 50, offset: PageOffset = 0) -> AssetPage:
    """List registered assets without exposing repository credentials or source metadata."""
    return AssetPage.model_validate(asset_services.list_assets(limit=limit, offset=offset))


@server.tool(annotations=_READ_ONLY)
def get_asset_coverage() -> AssetCoverage:
    """Summarize scan recency for enabled assets registered in CicloSec."""
    return AssetCoverage.model_validate(asset_services.get_asset_coverage())


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_scan_history(
    asset_id: AssetId | None = None,
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> ScanRunPage:
    """List scan status and timing without returning raw output, errors, or metadata."""
    return ScanRunPage.model_validate(
        scan_services.list_scan_history(
            asset_id=asset_id,
            limit=limit,
            offset=offset,
        )
    )


@server.tool(annotations=_INTELLIGENCE_WRITE)
@_close_idle_connection
def run_scan(asset_id: ScanRequestAssetId, confirm: StrictBool) -> ScanRequestResult:
    """Request a registered asset scan; inspect its history before retrying."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    try:
        operator = _scan_operator()
        return ScanRequestResult.model_validate(
            scan_services.request_mcp_scan(asset_id=asset_id, actor=operator)
        )
    except scan_services.ScanAssetInvalid as error:
        raise ValueError(str(error)) from None
    except scan_services.RepositoryScannerNetworkNotAuthorized:
        raise PermissionError("Repository scanner network access is not authorized.") from None
    except PermissionDenied:
        raise PermissionError("MCP scan authorization was revoked or disabled.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP scan reservation or dispatch status is unavailable.")
        raise RuntimeError(
            "Scan status is unavailable; inspect scan history before retrying."
        ) from None


@server.tool(annotations=_READ_ONLY)
def list_sbom_components(
    asset_id: AssetId,
    scan_run_id: ScanRunId | None = None,
    limit: PageLimit = 100,
    offset: PageOffset = 0,
) -> ComponentPage:
    """List normalized components from the latest SBOM or a selected asset scan."""
    return ComponentPage.model_validate(
        inventory_services.list_asset_components(
            asset_id=asset_id,
            scan_run_id=scan_run_id,
            limit=limit,
            offset=offset,
        )
    )


@server.tool(annotations=_READ_ONLY)
def list_findings(
    asset_id: AssetId | None = None,
    affected_status: AffectedStatus | None = None,
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> FindingPage:
    """List redacted findings, correlation evidence, and risk explanations."""
    return FindingPage.model_validate(
        finding_services.list_finding_summaries(
            asset_id=asset_id,
            affected_status=affected_status,
            limit=limit,
            offset=offset,
        )
    )


@server.tool(annotations=_FINDING_DECISION_WRITE)
def review_finding(
    finding_id: FindingId,
    status: FindingDecisionStatus,
    reason: Annotated[str, Field(min_length=1, max_length=4000)],
    confirm: StrictBool,
    assignee_id: Annotated[int | None, Field(gt=0)] = None,
) -> FindingDecisionResult:
    """Record an auditable human finding decision after explicit confirmation."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    operator = _finding_decision_operator()
    assignee = None
    if assignee_id is not None:
        try:
            assignee = get_user_model().objects.get(pk=assignee_id, is_active=True)
        except get_user_model().DoesNotExist:
            raise ValueError("Assignee is not valid.") from None
    try:
        decision = finding_services.review_finding(
            finding_id=finding_id,
            status=status,
            reason=reason,
            actor=operator,
            assignee=assignee,
            require_staff=True,
            require_mcp_permission=True,
        )
    except finding_services.FindingDecisionError as error:
        raise ValueError(str(error)) from None
    except PermissionDenied:
        raise PermissionError("MCP administrator authorization was revoked.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        raise RuntimeError("The human finding decision could not be recorded.") from None
    return FindingDecisionResult(
        finding_id=decision.finding_id,
        status=decision.status,
        assignee_id=decision.assignee_id,
        decided_by_id=decision.decided_by_id,
        reason=decision.reason,
    )


@server.tool(annotations=_READ_ONLY)
def get_intelligence_freshness() -> SourceFreshnessResult:
    """Report the current freshness state of each intelligence provider."""
    sources = []
    for provider in AdvisoryRecord.Provider.values:
        freshness = get_source_freshness(provider)
        sources.append(
            SourceFreshnessSummary(
                provider=freshness.provider,
                status=freshness.status,
                last_attempt_at=freshness.last_attempt_at,
                last_success_at=freshness.last_success_at,
                source_updated_at=freshness.source_updated_at,
                coverage_basis=freshness.coverage_basis,
                coverage_start_at=freshness.coverage_start_at,
                coverage_end_at=freshness.coverage_end_at,
                coverage_complete=freshness.coverage_complete,
            )
        )
    return SourceFreshnessResult(sources=sources)


@server.tool(annotations=_READ_ONLY)
def get_manual_intelligence_sync_status() -> ManualSyncResult:
    """Report manually requested intelligence synchronization status to an administrator."""
    operator = _intelligence_operator()
    try:
        return ManualSyncResult.model_validate(
            get_manual_sync_status(actor=operator, require_staff=True)
        )
    except PermissionDenied:
        raise PermissionError("MCP administrator authorization was revoked.") from None
    except DatabaseError:
        raise RuntimeError("Intelligence synchronization status is unavailable.") from None


@server.tool(annotations=_INTELLIGENCE_WRITE)
def request_intelligence_sync(
    confirm: StrictBool,
    provider: Literal["nvd", "osv", "github_advisories", "cisa_kev", "epss"] | None = None,
) -> ManualSyncResult:
    """Request one or all external providers after explicit administrator confirmation."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    operator = _intelligence_operator()
    try:
        return ManualSyncResult.model_validate(
            request_manual_sync(
                actor=operator,
                confirm=True,
                channel=ManualSyncAuditEntry.Channel.MCP,
                provider=provider,
            )
        )
    except PermissionDenied:
        raise PermissionError("MCP administrator authorization was revoked.") from None
    except (
        DatabaseError,
        ConfigurationError,
        ConfigurationState.DoesNotExist,
        ManualSyncUnavailable,
    ):
        raise RuntimeError(
            "Intelligence synchronization is unavailable; inspect its status before retrying."
        ) from None


def main() -> None:
    """Serve the local MCP protocol over stdio."""
    mcp_config = _mcp_config()
    if not mcp_config.enabled:
        raise SystemExit("MCP server is disabled by local configuration.")
    if mcp_config.transport != "stdio":
        raise RuntimeError("CicloSec MCP supports only the local stdio transport.")
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
