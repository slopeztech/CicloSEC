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
from django.contrib.auth.models import AbstractBaseUser, Group
from django.core.exceptions import PermissionDenied
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DatabaseError, connection, transaction
from django.db.models.deletion import ProtectedError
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
from rest_framework.exceptions import PermissionDenied as APIPermissionDenied
from rest_framework.exceptions import ValidationError as APIValidationError
from rest_framework.test import APIRequestFactory, force_authenticate

from ciclosec.assets import ip_targets, mcp_management, web_targets
from ciclosec.assets import services as asset_services
from ciclosec.assets.api.views import AssetViewSet, WebTargetViewSet
from ciclosec.assets.models import (
    Asset,
    IPAuthorizationEvent,
    IPTarget,
    OpenAPIDocument,
    WebTarget,
    WebVerificationEvent,
)
from ciclosec.common.config import ConfigurationError, McpConfig
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import (
    ConfigurationConflict,
    configuration_snapshot,
    configuration_values,
    get_effective_config,
    lock_mcp_permission,
    update_configuration,
)
from ciclosec.findings import services as finding_services
from ciclosec.intelligence.manual_sync_service import (
    ManualSyncUnavailable,
    get_manual_sync_status,
    request_manual_sync,
)
from ciclosec.intelligence.models import AdvisoryRecord, ManualSyncAuditEntry
from ciclosec.intelligence.services import get_provider_details, get_source_freshness
from ciclosec.inventory import services as inventory_services
from ciclosec.mcp.schemas import (
    AccountAdminPage,
    AccountSummary,
    AssetCoverage,
    AssetPage,
    AssetSource,
    AssetSummary,
    AuditPage,
    ComponentPage,
    ConfigurationResult,
    ConfigurationUpdateResult,
    DashboardSummary,
    FindingDecisionResult,
    FindingPage,
    FindingSummary,
    GroupAdminPage,
    GroupSummary,
    IPAuthorizationEventDetail,
    IPAuthorizationHistory,
    IPTargetSummary,
    ManualSyncResult,
    OpenAPIMetadata,
    PermissionAdminPage,
    PortPage,
    ProviderDetails,
    ReportHistoryPage,
    ScanCancellationResult,
    ScanCoverage,
    ScanQueueStatus,
    ScanRequestResult,
    ScanRunPage,
    ScanRunSummary,
    ScheduleChangeResult,
    ScheduleSummary,
    SourceFreshnessResult,
    SourceFreshnessSummary,
    WebCheckResults,
    WebOwnershipResult,
    WebVerificationHistory,
    WebVerificationSummary,
)
from ciclosec.project import account_api, account_services
from ciclosec.scanners.spectral import MAX_OPENAPI_BYTES
from ciclosec.scans import report_history
from ciclosec.scans import services as scan_services
from ciclosec.scans.models import ReportAuditEntry, ReportHistoryEntry, ScanRun
from ciclosec.scans.report_renderers import FORMATS, ReportFormat, render_report
from ciclosec.scans.reports import (
    ReportError,
    build_report,
    record_report_history,
    web_checks_for_scan,
)
from ciclosec.scans.scheduling import describe_schedule
from ciclosec.web.services import get_dashboard_summary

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


def _scan_cancellation_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_scan_cancellation:
        raise PermissionError("MCP scan cancellation is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


def _asset_management_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_asset_management:
        raise PermissionError("MCP asset management is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


def _target_authorization_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_target_authorization:
        raise PermissionError("MCP target authorization is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


def _openapi_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_openapi_management:
        raise PermissionError("MCP OpenAPI document management is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff:
        raise PermissionError("MCP administrator authentication failed.")
    return user


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_openapi_metadata(asset_id: AssetId) -> OpenAPIMetadata:
    """Read uploaded OpenAPI metadata, never its contents."""
    try:
        actor = _openapi_operator()
        with transaction.atomic():
            lock_mcp_permission("allow_openapi_management")
            authorized = get_user_model().objects.select_for_update().filter(
                pk=actor.pk, is_active=True, is_staff=True
            ).exists()
            if not get_effective_config().mcp.enabled or not authorized:
                raise PermissionDenied("MCP operator authorization was revoked.")
            target = WebTarget.objects.get(asset_id=asset_id)
            if target.asset.kind != Asset.Kind.WEB_SERVICE:
                raise ToolError("OpenAPI requires a web service asset.")
            document = OpenAPIDocument.objects.filter(target=target).first()
            return OpenAPIMetadata(
                present=document is not None, sha256=document.sha256 if document else None,
                uploaded_at=document.uploaded_at if document else None,
                current_scope=(
                    document.target_revision == target.source_revision if document else None
                ),
                source_revision=target.source_revision,
            )
    except WebTarget.DoesNotExist:
        raise ToolError("Web target not found.") from None
    except (PermissionError, PermissionDenied):
        raise ToolError("MCP OpenAPI document management is not authorized.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP OpenAPI document storage or configuration is unavailable.")
        raise ToolError("MCP OpenAPI document management is unavailable.") from None


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
def manage_openapi_document(
    asset_id: AssetId, operation: Literal["upload", "delete"],
    source_revision: Annotated[StrictInt, Field(ge=0)], confirm: StrictBool,
) -> dict[str, bool]:
    """Manage a document using only the file path configured by the trusted MCP host."""
    try:
        if confirm is not True:
            raise ToolError("Explicit confirmation is required.")
        actor = _openapi_operator()
        target = WebTarget.objects.get(asset_id=asset_id)
        data: dict[str, object] = {
            "operation": operation, "confirm": "true", "source_revision": str(source_revision),
        }
        if operation == "upload":
            path = os.environ.get("CICLOSEC_MCP_OPENAPI_PATH")
            if not path:
                raise ToolError("Set CICLOSEC_MCP_OPENAPI_PATH in the trusted MCP host.")
            try:
                with open(path, "rb") as source:
                    content = source.read(MAX_OPENAPI_BYTES + 1)
            except OSError:
                logger.error("Unable to read the configured MCP OpenAPI document.")
                raise ToolError("Unable to read the configured OpenAPI document.") from None
            if len(content) > MAX_OPENAPI_BYTES:
                raise ToolError("The configured OpenAPI document exceeds the size limit.")
            data["file"] = SimpleUploadedFile("openapi", content)
        request = APIRequestFactory().post("/internal-openapi/", data, format="multipart")
        force_authenticate(request, user=actor)
        response = WebTargetViewSet.as_view({"post": "openapi"})(
            request, pk=str(target.pk), audit_channel="MCP", require_mcp_permission=True
        )
        if response.status_code != 200:
            raise ToolError(f"OpenAPI document change failed (HTTP {response.status_code}).")
        return {"present": operation == "upload"}
    except WebTarget.DoesNotExist:
        raise ToolError("Web target not found.") from None
    except (PermissionError, PermissionDenied, APIPermissionDenied):
        raise ToolError("MCP OpenAPI document management is not authorized.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP OpenAPI document storage or configuration is unavailable.")
        raise ToolError("MCP OpenAPI document management is unavailable.") from None


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_scan_schedule(asset_id: AssetId) -> ScheduleSummary:
    """Review the current source, schedule, and authorization fingerprint."""
    asset = Asset.objects.filter(pk=asset_id).first()
    if asset is None:
        raise ToolError("Asset not found.")
    result = describe_schedule(asset)
    if isinstance(result["source"], dict):
        result["source"].pop("credential_env", None)
    return ScheduleSummary.model_validate(result)


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_dashboard(
    asset_id: AssetId | None = None,
    affected_status: AffectedStatus | None = None,
    assets_page: Annotated[int, Field(ge=1)] = 1,
    scans_page: Annotated[int, Field(ge=1)] = 1,
    findings_page: Annotated[int, Field(ge=1)] = 1,
) -> DashboardSummary:
    """Read the same bounded coverage and activity summary as the dashboard API."""
    return DashboardSummary.model_validate(get_dashboard_summary(
        asset_id=asset_id, affected_status=affected_status, assets_page=assets_page,
        scans_page=scans_page, findings_page=findings_page,
    ))


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_scan_queue() -> ScanQueueStatus:
    """Read recorded queue capacity and delivery uncertainty, not worker health."""
    return ScanQueueStatus.model_validate(scan_services.get_scan_queue_status())


@server.tool(annotations=_INTELLIGENCE_WRITE)
@_close_idle_connection
def change_scan_schedule(
    asset_id: AssetId, enabled: StrictBool, confirm: StrictBool,
    source_fingerprint: str | None = None,
) -> ScheduleChangeResult:
    """Enable or disable a schedule; enabling immediately requests the first scan."""
    try:
        if confirm is not True:
            raise ToolError("Explicit confirmation is required.")
        config = _mcp_config()
        if not config.enabled or not config.allow_scan_scheduling:
            raise PermissionError("MCP scan scheduling is disabled.")
        username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
        password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
        if not username or not password:
            raise PermissionError("MCP administrator authentication is required.")
        actor = authenticate(username=username, password=password)
        if actor is None or not actor.is_active or not actor.is_staff:
            raise PermissionError("MCP administrator authentication failed.")
        request = APIRequestFactory().post(
            "/internal-schedule/", {
                "enabled": enabled, "confirm": True, "source_fingerprint": source_fingerprint,
            }, format="json"
        )
        force_authenticate(request, user=actor)
        view = AssetViewSet.as_view({"post": "scan_schedule"})
        response = view(
            request, pk=str(asset_id), audit_channel="MCP", require_mcp_permission=True
        )
        if response.status_code not in (200, 202):
            data = response.data if isinstance(response.data, dict) else {}
            scan_id = data.get("scan_id")
            suffix = f" Scan ID: {scan_id}." if isinstance(scan_id, int) else ""
            raise ToolError(
                f"Schedule change failed or delivery is uncertain (HTTP {response.status_code})."
                f"{suffix}"
            )
        return ScheduleChangeResult.model_validate(response.data)
    except (PermissionError, PermissionDenied, APIPermissionDenied):
        raise ToolError("MCP scan scheduling is not authorized.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP scan scheduling storage or configuration is unavailable.")
        raise ToolError("MCP scan scheduling is unavailable; inspect scan history.") from None


@server.tool(annotations=_INTELLIGENCE_WRITE)
@_close_idle_connection
def manage_web_ownership(
    asset_id: AssetId,
    operation: Literal["challenge", "verify"],
    confirm: StrictBool,
    method: Literal["dns", "https"] | None = None,
) -> WebOwnershipResult:
    """Create a public ownership challenge or perform bounded verification."""
    try:
        if confirm is not True:
            raise ToolError("Explicit confirmation is required.")
        actor = _target_authorization_operator()
        if operation == "challenge":
            if method is None:
                raise ToolError("A challenge method is required.")
            target = web_targets.create_web_challenge(
                asset_id=asset_id, actor=actor, method=method, require_mcp_permission=True
            )
            return WebOwnershipResult(
                result="challenge", method=target.challenge_method, challenge=target.challenge,
                challenge_expires_at=target.challenge_expires_at,
            )
        if method is not None:
            raise ToolError("A challenge method is only accepted when creating a challenge.")
        result = web_targets.complete_web_verification(
            asset_id=asset_id, actor=actor, require_mcp_permission=True
        )
        return WebOwnershipResult(result=result)
    except (Asset.DoesNotExist, WebTarget.DoesNotExist):
        raise ToolError("Web target not found.") from None
    except (PermissionError, PermissionDenied, APIPermissionDenied):
        raise ToolError("MCP target authorization is not permitted.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP target authorization storage or configuration is unavailable.")
        raise ToolError("MCP target authorization is unavailable.") from None


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
def manage_ip_authorization(
    asset_id: AssetId,
    operation: Literal["authorize", "revoke"],
    source_revision: Annotated[StrictInt, Field(ge=0)],
    confirm: StrictBool,
    reference: str = "",
) -> IPTargetSummary:
    """Authorize or revoke the reviewed exact IP scope; requires a superuser."""
    try:
        if confirm is not True:
            raise ToolError("Explicit confirmation is required.")
        actor = _target_authorization_operator()
        target = ip_targets.set_ip_authorization(
            asset_id=asset_id, actor=actor, reference=reference, expected_revision=source_revision,
            enabled=operation == "authorize", require_mcp_permission=True,
        )
        return _ip_target_summary(target)
    except (Asset.DoesNotExist, IPTarget.DoesNotExist):
        raise ToolError("IP target not found.") from None
    except (PermissionError, PermissionDenied, APIPermissionDenied):
        raise ToolError("MCP IP authorization requires an active staff superuser.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP target authorization storage or configuration is unavailable.")
        raise ToolError("MCP target authorization is unavailable.") from None
    except ValueError as error:
        raise ToolError(str(error)) from None


@server.tool(annotations=ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
))
@_close_idle_connection
def manage_asset(
    resource: mcp_management.Resource,
    operation: Literal["create", "update", "delete"],
    values: dict[str, object],
    confirm: StrictBool,
    resource_id: ReportId | None = None,
) -> dict[str, object]:
    """Create, edit or delete a registered asset or source; deletion requires a superuser."""
    try:
        actor = _asset_management_operator()
        return mcp_management.manage_resource(
            actor=actor, resource=resource, operation=operation, values=values,
            resource_id=resource_id, confirm=confirm,
        )
    except mcp_management.ResourceNotFound:
        raise ToolError("Asset or source not found.") from None
    except ProtectedError:
        raise ToolError("The resource is referenced and cannot be deleted.") from None
    except (PermissionError, PermissionDenied, APIPermissionDenied):
        raise ToolError("MCP asset management is not authorized.") from None
    except APIValidationError:
        raise ToolError("Invalid asset fields, resource ID, or confirmation.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP asset management storage or configuration is unavailable.")
        raise ToolError("MCP asset management is unavailable.") from None


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
def cancel_scan(
    scan_id: ReportId,
    operation: Literal["queued", "ip", "web"],
    confirm: StrictBool,
) -> ScanCancellationResult:
    """Cancel a queued scan or request cooperative cancellation of a running web/IP scan."""
    try:
        actor = _scan_cancellation_operator()
        operations: dict[str, Literal["cancel", "cancel_ip", "cancel_web"]] = {
            "queued": "cancel", "ip": "cancel_ip", "web": "cancel_web",
        }
        scan, status = scan_services.cancel_scan(
            scan_id=scan_id, actor=actor, operation=operations[operation],
            channel="MCP", confirm=confirm,
        )
        return ScanCancellationResult(
            id=scan.pk, status=scan.status, cancellation_pending=status == 202
        )
    except ScanRun.DoesNotExist:
        raise ToolError("Scan not found.") from None
    except scan_services.ScanCancellationConflict as error:
        raise ToolError(str(error)) from None
    except (PermissionError, PermissionDenied, APIPermissionDenied):
        raise ToolError("MCP scan cancellation is not authorized.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP scan cancellation storage or configuration is unavailable.")
        raise ToolError("MCP scan cancellation is unavailable.") from None
    except ValueError:
        raise ToolError("Scan cancellation requires confirmation and valid state.") from None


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


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_report_history(limit: PageLimit = 50, offset: PageOffset = 0) -> ReportHistoryPage:
    """List report metadata visible to the authenticated MCP operator."""
    try:
        actor = _report_operator()
        return ReportHistoryPage.model_validate(
            report_history.list_history(actor.pk, "MCP", limit=limit, offset=offset)
        )
    except (PermissionError, PermissionDenied):
        raise ToolError("MCP report history is not authorized.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP report history storage or configuration is unavailable.")
        raise ToolError("MCP report history is unavailable.") from None


@server.tool(annotations=ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
))
@_close_idle_connection
def delete_report_history(entry_id: ReportId, confirm: StrictBool) -> dict[str, bool]:
    """Delete an authorized history entry after explicit confirmation."""
    try:
        actor = _report_operator()
        report_history.delete_history(actor.pk, entry_id, "MCP", confirm=confirm)
        return {"deleted": True}
    except ReportHistoryEntry.DoesNotExist:
        raise ToolError("Report history entry not found.") from None
    except (PermissionError, PermissionDenied):
        raise ToolError("MCP report history is not authorized.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP report history storage or configuration is unavailable.")
        raise ToolError("MCP report history is unavailable.") from None
    except ValueError:
        raise ToolError("Explicit confirmation is required.") from None


def _configuration_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_configuration:
        raise PermissionError("MCP configuration access is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff or not user.is_superuser:
        raise PermissionError("MCP superuser authentication failed.")
    return user


def _account_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_account_management:
        raise PermissionError("MCP account administration is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff or not user.is_superuser:
        raise PermissionError("MCP superuser authentication failed.")
    return user


def _account_tool[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    @wraps(func)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except (PermissionError, PermissionDenied):
            raise ToolError("MCP account administration is not authorized.") from None
        except APIValidationError:
            raise ToolError("Invalid account or group fields, password, or confirmation.") from None
        except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
            logger.error("MCP account administration storage or configuration is unavailable.")
            raise ToolError("MCP account administration is unavailable.") from None
    return wrapped


def _validated_account_fields(
    serializer_class: type[account_api.StrictSerializer], fields: dict[str, object]
) -> dict[str, object]:
    serializer = serializer_class(data=fields)
    serializer.is_valid(raise_exception=True)
    return dict(serializer.validated_data)


def _password_fields(usable_password: bool) -> dict[str, object]:
    if not usable_password:
        return {"usable_password": False}
    password = os.environ.get("CICLOSEC_MCP_ACCOUNT_PASSWORD")
    if not password:
        raise ToolError("Set CICLOSEC_MCP_ACCOUNT_PASSWORD in the trusted MCP host.")
    return {"usable_password": True, "password1": password, "password2": password}


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_account_tool
def list_accounts(limit: PageLimit = 50, offset: PageOffset = 0) -> AccountAdminPage:
    """List local accounts; requires explicitly enabled MCP superuser administration."""
    actor = _account_operator()
    return AccountAdminPage.model_validate(
        account_services.list_accounts(actor.pk, "MCP", limit=limit, offset=offset)
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_account_tool
def get_account(account_id: ReportId) -> AccountSummary:
    """Read one local account without password data."""
    actor = _account_operator()
    try:
        return AccountSummary.model_validate(
            account_services.get_account(actor.pk, account_id, "MCP")
        )
    except get_user_model().DoesNotExist:
        raise ToolError("Account not found.") from None


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_account_tool
def list_groups(limit: PageLimit = 50, offset: PageOffset = 0) -> GroupAdminPage:
    """List local groups and their permission IDs."""
    actor = _account_operator()
    return GroupAdminPage.model_validate(
        account_services.list_groups(actor.pk, "MCP", limit=limit, offset=offset)
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_account_tool
def get_group(group_id: ReportId) -> GroupSummary:
    """Read one local group and its permission IDs."""
    actor = _account_operator()
    try:
        return GroupSummary.model_validate(account_services.get_group(actor.pk, group_id, "MCP"))
    except Group.DoesNotExist:
        raise ToolError("Group not found.") from None


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_account_tool
def list_permissions(limit: PageLimit = 50, offset: PageOffset = 0) -> PermissionAdminPage:
    """List permission IDs available for local users and groups."""
    actor = _account_operator()
    return PermissionAdminPage.model_validate(
        account_services.list_permissions(actor.pk, "MCP", limit=limit, offset=offset)
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_intelligence_provider(
    provider: str, limit: PageLimit = 50, offset: PageOffset = 0
) -> ProviderDetails:
    """Read redacted provider coverage and recent synchronization activity."""
    if provider not in AdvisoryRecord.Provider.values:
        raise ToolError("Invalid intelligence provider.")
    return ProviderDetails.model_validate(
        get_provider_details(provider, limit=limit, offset=offset)
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_account_tool
def list_audit(
    kind: Literal["actions", "configuration", "reports", "intelligence"],
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> AuditPage:
    """List redacted audit metadata for an authenticated MCP superuser."""
    actor = _account_operator()
    return AuditPage.model_validate(account_services.list_audit(
        actor.pk, "MCP", kind=kind, limit=limit, offset=offset
    ))


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_account_tool
def create_account(
    username: str, confirm: StrictBool, usable_password: StrictBool = True
) -> AccountSummary:
    """Create an account. A usable password comes only from the trusted host environment."""
    actor = _account_operator()
    data = _validated_account_fields(
        account_api.AccountCreation,
        {"username": username, "confirm": confirm, **_password_fields(usable_password)},
    )
    return AccountSummary.model_validate(account_services.create_account(actor.pk, data, "MCP"))


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_account_tool
def update_account(
    account_id: ReportId, changes: dict[str, object], confirm: StrictBool
) -> AccountSummary:
    """Update an account's profile, roles, groups, or permissions with confirmation."""
    actor = _account_operator()
    data = _validated_account_fields(account_api.AccountUpdate, {**changes, "confirm": confirm})
    try:
        return AccountSummary.model_validate(
            account_services.update_account(actor.pk, account_id, data, "MCP")
        )
    except get_user_model().DoesNotExist:
        raise ToolError("Account not found.") from None


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_account_tool
def change_account_password(
    account_id: ReportId, confirm: StrictBool, usable_password: StrictBool = True
) -> AccountSummary:
    """Change a password using only CICLOSEC_MCP_ACCOUNT_PASSWORD in the trusted host."""
    actor = _account_operator()
    data = _validated_account_fields(
        account_api.PasswordChange, {"confirm": confirm, **_password_fields(usable_password)}
    )
    try:
        return AccountSummary.model_validate(
            account_services.change_password(actor.pk, account_id, data, "MCP")
        )
    except get_user_model().DoesNotExist:
        raise ToolError("Account not found.") from None


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_account_tool
def save_group(
    changes: dict[str, object], confirm: StrictBool, group_id: ReportId | None = None
) -> GroupSummary:
    """Create a group or update the identified group and permission IDs."""
    actor = _account_operator()
    data = _validated_account_fields(account_api.GroupUpdate, {**changes, "confirm": confirm})
    try:
        return GroupSummary.model_validate(
            account_services.save_group(actor.pk, data, "MCP", group_id)
        )
    except Group.DoesNotExist:
        raise ToolError("Group not found.") from None


@server.tool(annotations=ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
))
@_close_idle_connection
@_account_tool
def delete_group(group_id: ReportId, confirm: StrictBool) -> dict[str, bool]:
    """Delete an existing group after explicit confirmation."""
    actor = _account_operator()
    try:
        account_services.delete_group(actor.pk, group_id, {"confirm": confirm}, "MCP")
    except Group.DoesNotExist:
        raise ToolError("Group not found.") from None
    return {"deleted": True}


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_configuration() -> ConfigurationResult:
    """Read editable configuration without credential settings."""
    from django.conf import settings

    try:
        operator = _configuration_operator()
        with transaction.atomic():
            lock_mcp_permission("allow_configuration")
            if not get_effective_config().mcp.enabled:
                raise PermissionDenied("MCP is disabled.")
            if not get_user_model().objects.select_for_update().filter(
                pk=operator.pk, is_active=True, is_staff=True, is_superuser=True
            ).exists():
                raise PermissionDenied("MCP superuser authorization was revoked.")
            revision, config = configuration_snapshot(settings.CICLOSEC_CONFIG)
            return ConfigurationResult(revision=revision, options=configuration_values(config))
    except (PermissionError, PermissionDenied):
        raise ToolError(
            "MCP configuration authorization is required and must remain enabled."
        ) from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP configuration storage or its contents are unavailable.")
        raise ToolError("MCP configuration is unavailable.") from None


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
def change_configuration(
    revision: Annotated[StrictInt, Field(ge=0)],
    changes: dict[str, object],
    confirm: StrictBool,
) -> ConfigurationUpdateResult:
    """Apply confirmed, audited editable configuration changes."""
    from django.conf import settings

    try:
        operator = _configuration_operator()
        result = update_configuration(
            actor=operator,
            changes=changes,
            expected_revision=revision,
            confirm=confirm,
            base=settings.CICLOSEC_CONFIG,
            require_mcp_permission=True,
        )
        return ConfigurationUpdateResult(revision=result)
    except ConfigurationConflict:
        raise ToolError("Configuration changed; reload and try again.") from None
    except ConfigurationError:
        raise ToolError("Invalid configuration changes.") from None
    except (PermissionError, PermissionDenied):
        raise ToolError(
            "MCP configuration authorization is required and must remain enabled."
        ) from None
    except (DatabaseError, ConfigurationState.DoesNotExist):
        logger.error("MCP configuration storage is unavailable.")
        raise ToolError("MCP configuration is unavailable.") from None


@server.tool(annotations=_REPORT_WRITE, structured_output=False)
@_close_idle_connection
def generate_report(
    format: ReportFormat,
    scan_id: ReportId | None = None,
    asset_id: ReportId | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    affected_status: AffectedStatus | None = None,
    include_packages: bool = False,
    include_evidence: bool = False,
) -> CallToolResult:
    """Generate an audited report for one scan or an asset and optional period."""
    try:
        operator = _report_operator()
        if include_packages and format not in {"html", "pdf", "markdown", "xlsx"}:
            raise ReportError("Package details are only available in human-readable formats.")
        report = build_report(
            scan_id=scan_id,
            asset_id=asset_id,
            start=start,
            end=end,
            affected_status=affected_status,
            include_packages=include_packages,
            include_evidence=include_evidence,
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
            resource = TextResourceContents(uri=uri, mime_type=mime, text=content.decode("utf-8"))
        result = CallToolResult(
            content=[EmbeddedResource(resource=resource)],
            structured_content=report.model_dump(mode="json"),
        )
        with transaction.atomic():
            lock_mcp_permission("allow_report_generation")
            if not get_effective_config().mcp.enabled:
                raise PermissionDenied("MCP is disabled.")
            if (
                not get_user_model()
                .objects.select_for_update()
                .filter(pk=operator.pk, is_active=True, is_staff=True)
                .exists()
            ):
                raise PermissionDenied("MCP administrator authorization was revoked.")
            ReportAuditEntry.objects.create(
                actor_id=operator.pk,
                asset_id_value=report.scope.asset_id,
                scan_id_value=report.scope.scan_id,
                start=report.scope.start,
                end=report.scope.end,
                affected_status=affected_status or "",
                format=format,
                include_packages=include_packages,
                include_evidence=include_evidence,
            )
            record_report_history(report, actor_id=operator.pk, format=format, channel="mcp")
        return result
    except ReportError as error:
        raise ToolError(str(error)) from None
    except (PermissionError, PermissionDenied):
        raise ToolError("MCP report authorization is required and must remain enabled.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        logger.error("MCP report generation or auditing is unavailable.")
        raise ToolError("MCP report generation is unavailable.") from None


@server.tool(annotations=_READ_ONLY)
def list_assets(
    limit: PageLimit = 50, offset: PageOffset = 0, kind: str | None = None,
    enabled: bool | None = None, search: Annotated[str | None, Field(max_length=200)] = None,
) -> AssetPage:
    """List registered assets without exposing repository credentials or source metadata."""
    return AssetPage.model_validate(
        asset_services.list_assets(
            limit=limit, offset=offset, kind=kind, enabled=enabled, search=search
        )
    )


@server.tool(annotations=_READ_ONLY)
def get_asset(asset_id: AssetId) -> AssetSummary:
    """Read an asset by ID without source credentials."""
    page = AssetPage.model_validate(
        asset_services.list_assets(limit=1, offset=0, asset_id=asset_id)
    )
    if not page.items:
        raise ToolError("Asset not found.")
    return page.items[0]


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_asset_source(
    asset_id: AssetId,
    resource: Literal["repository", "container_image", "web_target", "ip_target"],
) -> AssetSource:
    """Read an existing source and its management ID without credentials or challenges."""
    try:
        return AssetSource.model_validate(
            mcp_management.get_source(resource=resource, asset_id=asset_id)
        )
    except mcp_management.ResourceNotFound:
        raise ToolError("Asset source not found.") from None


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_web_target(asset_id: AssetId) -> WebVerificationSummary:
    """Read the registered scope and current verification status, without challenge tokens."""
    target = WebTarget.objects.filter(asset_id=asset_id).first()
    if target is None:
        raise ToolError("No web target is registered for this asset.")
    return WebVerificationSummary(
        host=target.host,
        scheme=target.scheme,
        port=target.port,
        path_scope=target.path_scope,
        source_revision=target.source_revision,
        verified=target.is_verified,
        verified_at=target.verified_at,
        verified_until=target.verified_until,
        verified_method=target.verified_method,
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_ip_target(asset_id: AssetId) -> IPTargetSummary:
    """Read the authorization and limits for a registered individual IP."""
    target = IPTarget.objects.filter(asset_id=asset_id).first()
    if target is None:
        raise ToolError("No IP target is registered for this asset.")
    return _ip_target_summary(target)


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_web_verification_history(
    asset_id: AssetId, limit: PageLimit = 50, offset: PageOffset = 0
) -> WebVerificationHistory:
    """List ownership events without challenge tokens."""
    if not WebTarget.objects.filter(asset_id=asset_id).exists():
        raise ToolError("Web target not found.")
    events = WebVerificationEvent.objects.filter(asset_id_snapshot=asset_id).order_by(
        "-created_at", "-id"
    )
    fields = (
        "id", "actor_id", "host", "source_revision", "method", "outcome",
        "created_at", "verified_until",
    )
    return WebVerificationHistory.model_validate({
        "total": events.count(), "limit": limit, "offset": offset,
        "items": list(events.values(*fields)[offset:offset + limit]),
    })


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_ip_authorization_history(
    asset_id: AssetId, limit: PageLimit = 50, offset: PageOffset = 0
) -> IPAuthorizationHistory:
    """List recorded IP authorization events and scope fingerprints."""
    if not IPTarget.objects.filter(asset_id=asset_id).exists():
        raise ToolError("IP target not found.")
    events = IPAuthorizationEvent.objects.filter(asset_id_snapshot=asset_id).order_by(
        "-created_at", "-id"
    )
    fields = (
        "id", "actor_id", "address", "source_revision", "outcome", "reference",
        "scope_sha256", "created_at", "authorized_until",
    )
    return IPAuthorizationHistory.model_validate({
        "total": events.count(), "limit": limit, "offset": offset,
        "items": list(events.values(*fields)[offset:offset + limit]),
    })


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_ip_authorization_event(
    asset_id: AssetId, event_id: ReportId,
) -> IPAuthorizationEventDetail:
    """Read the recorded IP scope, or null when an older event did not preserve it."""
    if not IPTarget.objects.filter(asset_id=asset_id).exists():
        raise ToolError("IP target not found.")
    event = IPAuthorizationEvent.objects.filter(asset_id_snapshot=asset_id, pk=event_id).values(
        "id", "actor_id", "address", "source_revision", "outcome", "reference",
        "scope_sha256", "created_at", "authorized_until", "scope",
    ).first()
    if event is None:
        raise ToolError("IP authorization event not found.")
    scope = event["scope"]
    if scope == {}:
        event["scope"] = None
    elif isinstance(scope, dict):
        try:
            event["scope"] = ip_targets.validate_ip_scope(**scope)
        except (TypeError, ValueError):
            raise ToolError("The recorded IP scope is invalid.") from None
    else:
        raise ToolError("The recorded IP scope is invalid.")
    return IPAuthorizationEventDetail.model_validate(event)


def _ip_target_summary(target: IPTarget) -> IPTargetSummary:
    return IPTargetSummary(
        address=target.address,
        port_count=len(target.ports),
        ports=target.ports,
        max_ports=target.max_ports,
        source_revision=target.source_revision,
        authorized=target.is_authorized,
        authorized_until=target.authorized_until,
        timeout_seconds=target.timeout_seconds,
        interval_seconds=target.interval_seconds,
        port_delay_seconds=target.port_delay_seconds,
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_ip_ports(scan_id: ScanRunId, limit: PageLimit = 50, offset: PageOffset = 0) -> PortPage:
    """Read a page of TCP observations; open ports are not vulnerability findings."""
    scan = ScanRun.objects.filter(pk=scan_id, scanner_name="tcp-inventory").first()
    if scan is None:
        raise ToolError("No IP scan is registered for this identifier.")
    observations = scan.ports.order_by("port")
    return PortPage.model_validate(
        {
            "scan_id": scan_id,
            "total": observations.count(),
            "limit": limit,
            "offset": offset,
            "items": list(
                observations.values(
                    "port",
                    "state",
                    "service",
                    "product",
                    "version",
                    "detection",
                )[offset : offset + limit]
            ),
        }
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_web_checks(scan_id: ScanRunId) -> WebCheckResults:
    """Read validated, redacted web posture checks for a registered web scan."""
    scan = ScanRun.objects.filter(pk=scan_id, scanner_name="web-posture").first()
    if scan is None:
        raise ToolError("No web scan is registered for this identifier.")
    try:
        checks = web_checks_for_scan(scan)
    except ReportError:
        raise ToolError("Web check results are invalid.") from None
    return WebCheckResults(scan_id=scan_id, checks=checks)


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
    status: str | None = None,
) -> ScanRunPage:
    """List scan status, timing, and fixed diagnostics without raw output or errors."""
    return ScanRunPage.model_validate(
        scan_services.list_scan_history(
            asset_id=asset_id,
            limit=limit,
            offset=offset,
            status=status,
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_scan(scan_id: ScanRunId) -> ScanRunSummary:
    """Read one sanitized scan summary by ID."""
    page = ScanRunPage.model_validate(scan_services.list_scan_history(
        asset_id=None, scan_id=scan_id, limit=1, offset=0,
    ))
    if not page.items:
        raise ToolError("Scan not found.")
    return page.items[0]


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_scan_coverage(scan_id: ScanRunId) -> ScanCoverage:
    """Read sanitized coverage, duration and version for each recorded scanner."""
    scan = ScanRun.objects.filter(pk=scan_id).first()
    if scan is None:
        raise ToolError("Scan not found.")
    try:
        return ScanCoverage.model_validate({
            "scan_id": scan_id, "sources": scan_services.scan_source_executions(scan),
        })
    except ValueError:
        logger.error("Scanner coverage metadata is invalid for scan %s.", scan_id)
        raise ToolError("Scanner coverage metadata is invalid.") from None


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
    source: str | None = None,
    search: Annotated[str | None, Field(max_length=200)] = None,
    scan_id: ScanRunId | None = None,
    sort: Literal["recent", "risk"] = "recent",
) -> FindingPage:
    """List redacted findings, correlation evidence, and risk explanations."""
    return FindingPage.model_validate(
        finding_services.list_finding_summaries(
            asset_id=asset_id,
            affected_status=affected_status,
            limit=limit,
            offset=offset,
            source=source,
            search=search,
            scan_id=scan_id,
            sort=sort,
        )
    )


@server.tool(annotations=_READ_ONLY)
def get_finding(finding_id: FindingId) -> FindingSummary:
    """Read one redacted finding and its human review history by ID."""
    page = FindingPage.model_validate(finding_services.list_finding_summaries(
        asset_id=None, affected_status=None, finding_id=finding_id, limit=1, offset=0,
    ))
    if not page.items:
        raise ToolError("Finding not found.")
    return page.items[0]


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
    provider: Literal[
        "nvd",
        "osv",
        "github_advisories",
        "cisa_kev",
        "epss",
        "debian_osv",
        "ubuntu_osv",
        "redhat_osv",
        "alpine_osv",
    ]
    | None = None,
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
