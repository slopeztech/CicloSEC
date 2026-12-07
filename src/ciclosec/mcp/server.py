"""Local MCP server for queries and explicitly enabled operator actions."""

from __future__ import annotations

import base64
import csv
import io
import logging
import os
from collections.abc import Callable
from contextlib import nullcontext
from datetime import datetime
from functools import wraps
from typing import Annotated, Any, Literal

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ciclosec.project.settings")

import django
from django.apps import apps

if not apps.ready:
    django.setup()

from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.models import AbstractBaseUser, Group
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DatabaseError, connection, transaction
from django.db.models import Prefetch, Q
from django.db.models.deletion import ProtectedError
from django.utils import timezone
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
from ciclosec.assets import metrics as project_metric_services
from ciclosec.assets import portfolio as portfolio_services
from ciclosec.assets import services as asset_services
from ciclosec.assets.access import (
    current_project_actor_id,
    project_actor,
    project_ids_for_actor,
    project_isolation_enabled,
    require_project_permission,
    visible_assets,
    visible_findings,
    visible_scans,
)
from ciclosec.assets.api.views import AssetViewSet, WebTargetViewSet
from ciclosec.assets.models import (
    Asset,
    IPAuthorizationEvent,
    IPTarget,
    OpenAPIDocument,
    Project,
    ProjectGroupGrant,
    ProjectTag,
    ProjectVersion,
    WebTarget,
    WebVerificationEvent,
)
from ciclosec.assets.portfolio import _lock_administrator
from ciclosec.common.config import ConfigurationError, McpConfig
from ciclosec.common.models import ConfigurationState
from ciclosec.common.settings_service import (
    ConfigurationConflict,
    configuration_snapshot,
    configuration_values,
    get_effective_config,
    lock_mcp_permission,
    locked_effective_config,
    update_configuration,
)
from ciclosec.findings import policies as policy_services
from ciclosec.findings import services as finding_services
from ciclosec.findings.models import (
    PolicyViolationReviewEvent,
    SecurityPolicy,
    SecurityPolicyEvaluation,
    SecurityPolicyViolation,
)
from ciclosec.intelligence import private_advisories as private_advisory_services
from ciclosec.intelligence.manual_sync_service import (
    ManualSyncUnavailable,
    get_manual_sync_status,
    request_manual_sync,
)
from ciclosec.intelligence.models import (
    AdvisoryRecord,
    ManualSyncAuditEntry,
)
from ciclosec.intelligence.services import get_provider_details, get_source_freshness
from ciclosec.inventory import services as inventory_services
from ciclosec.inventory.imports import (
    ImportConflict,
    ImportQueueFull,
    cancel_import,
    create_import,
    download_import,
)
from ciclosec.inventory.limits import MAX_SBOM_SIZE_BYTES
from ciclosec.inventory.models import SBOMImport, VEXDocument, VEXStatement
from ciclosec.inventory.sbom import SBOMValidationError
from ciclosec.inventory.vex import (
    VEXValidationError,
    export_vex_document,
    import_vex_document,
    vex_document_result,
    vex_statement_result,
)
from ciclosec.inventory.vex import (
    review_vex_statement as review_vex_statement_service,
)
from ciclosec.mcp.schemas import (
    AccountAdminPage,
    AccountSummary,
    AssetCoverage,
    AssetPage,
    AssetSource,
    AssetSummary,
    AuditPage,
    ComponentImpactPage,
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
    PolicyEvaluationPage,
    PolicyEvaluationResult,
    PolicyViolationPage,
    PolicyViolationReviewResult,
    PortPage,
    PrivateAdvisoryPage,
    ProjectMetricSnapshotComparison,
    ProjectMetricSnapshotPage,
    ProviderDetails,
    ReportHistoryPage,
    SBOMComparePage,
    SBOMGraphPage,
    SBOMLicensePage,
    ScanCancellationResult,
    ScanCoverage,
    ScanQueueStatus,
    ScanRequestResult,
    ScanRunPage,
    ScanRunSummary,
    ScheduleChangeResult,
    ScheduleSummary,
    ServicePage,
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
from ciclosec.workflows.execution import create_run
from ciclosec.workflows.models import Workflow, WorkflowRun
from ciclosec.workflows.report_actions import get_workflow_report
from ciclosec.workflows.secret_actions import WorkflowSecretError

logger = logging.getLogger(__name__)


def _close_idle_connection[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    @wraps(func)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            actor_id: int | None = None
            transaction_scope = (
                nullcontext() if connection.in_atomic_block else transaction.atomic()
            )
            with transaction_scope:
                config = locked_effective_config()
                if config.access.project_isolation_enabled:
                    username = os.environ.get("CICLOSEC_MCP_READ_USERNAME")
                    password = os.environ.get("CICLOSEC_MCP_READ_PASSWORD")
                    if not username or not password:
                        raise ToolError(
                            "Project isolation requires CICLOSEC_MCP_READ_USERNAME and "
                            "CICLOSEC_MCP_READ_PASSWORD for MCP access."
                        )
                    actor = authenticate(username=username, password=password)
                    if actor is None or not actor.is_active or actor.pk is None:
                        raise ToolError("MCP project access authentication failed.")
                    actor_id = actor.pk
                    project_ids_for_actor(actor_id)
            if actor_id is None:
                return func(*args, **kwargs)
            with project_actor(actor_id):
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
LicenseStatus = Literal["valid", "custom", "unknown", "invalid", "no_assertion", "none"]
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
FindingJustificationType = Literal[
    "accepted_risk",
    "false_positive",
    "mitigated",
    "not_applicable",
    "duplicate",
    "other",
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


def _require_mcp_asset_access(
    asset_id: int, permission: Literal["read", "operate", "export_sbom"]
) -> None:
    if not project_isolation_enabled():
        return
    actor_id = current_project_actor_id()
    if actor_id is None:
        raise PermissionDenied("MCP project access is not authorized.")
    with transaction.atomic():
        asset = visible_assets(actor_id).filter(pk=asset_id).only("project_id").first()
        if asset is None:
            raise PermissionDenied("MCP project access is not authorized.")
        require_project_permission(actor_id, asset.project_id, permission)


def _require_mcp_scan_access(
    scan_id: int, permission: Literal["read", "operate", "export_sbom"]
) -> None:
    if not project_isolation_enabled():
        return
    actor_id = current_project_actor_id()
    if actor_id is None:
        raise PermissionDenied("MCP project access is not authorized.")
    scan = visible_scans(actor_id).filter(pk=scan_id).only("asset_id").first()
    if scan is None:
        raise PermissionDenied("MCP project access is not authorized.")
    _require_mcp_asset_access(scan.asset_id, permission)


def _require_mcp_finding_access(
    finding_id: int, permission: Literal["read", "operate", "export_sbom"]
) -> None:
    if not project_isolation_enabled():
        return
    actor_id = current_project_actor_id()
    if actor_id is None:
        raise PermissionDenied("MCP project access is not authorized.")
    finding = visible_findings(actor_id).filter(pk=finding_id).only("asset_id").first()
    if finding is None:
        raise PermissionDenied("MCP project access is not authorized.")
    _require_mcp_asset_access(finding.asset_id, permission)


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
            authorized = (
                get_user_model()
                .objects.select_for_update()
                .filter(pk=actor.pk, is_active=True, is_staff=True)
                .exists()
            )
            if not get_effective_config().mcp.enabled or not authorized:
                raise PermissionDenied("MCP operator authorization was revoked.")
            if not visible_assets(None).filter(pk=asset_id).exists():
                raise ToolError("Web target not found.")
            target = WebTarget.objects.get(asset_id=asset_id)
            if target.asset.kind != Asset.Kind.WEB_SERVICE:
                raise ToolError("OpenAPI requires a web service asset.")
            document = OpenAPIDocument.objects.filter(target=target).first()
            return OpenAPIMetadata(
                present=document is not None,
                sha256=document.sha256 if document else None,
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
    asset_id: AssetId,
    operation: Literal["upload", "delete"],
    source_revision: Annotated[StrictInt, Field(ge=0)],
    confirm: StrictBool,
) -> dict[str, bool]:
    """Manage a document using only the file path configured by the trusted MCP host."""
    try:
        if confirm is not True:
            raise ToolError("Explicit confirmation is required.")
        actor = _openapi_operator()
        _require_mcp_asset_access(asset_id, "operate")
        if not visible_assets(None).filter(pk=asset_id).exists():
            raise ToolError("Web target not found.")
        target = WebTarget.objects.get(asset_id=asset_id)
        data: dict[str, object] = {
            "operation": operation,
            "confirm": "true",
            "source_revision": str(source_revision),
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
    asset = visible_assets(None).filter(pk=asset_id).first()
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
    return DashboardSummary.model_validate(
        get_dashboard_summary(
            asset_id=asset_id,
            affected_status=affected_status,
            assets_page=assets_page,
            scans_page=scans_page,
            findings_page=findings_page,
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_project_metric_snapshots(
    project_id: Annotated[int, Field(gt=0)],
    project_version_id: Annotated[int | None, Field(gt=0)] = None,
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> ProjectMetricSnapshotPage:
    """List immutable project metric snapshots within the authenticated project scope."""
    try:
        result = project_metric_services.list_project_metric_snapshots(
            actor_id=current_project_actor_id(),
            project_id=project_id,
            project_version_id=project_version_id,
            limit=limit,
            offset=offset,
        )
    except PermissionError as error:
        raise ToolError(str(error)) from None
    except ObjectDoesNotExist:
        raise ToolError("Project not found.") from None
    except ValidationError as error:
        raise ToolError(str(error)) from None
    return ProjectMetricSnapshotPage.model_validate(result)


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def compare_project_metric_snapshots(
    project_id: Annotated[int, Field(gt=0)],
    before_id: Annotated[int, Field(gt=0)],
    after_id: Annotated[int, Field(gt=0)],
) -> ProjectMetricSnapshotComparison:
    """Compare two snapshots from the same project and version scope."""
    try:
        result = project_metric_services.compare_project_metric_snapshots(
            actor_id=current_project_actor_id(),
            project_id=project_id,
            before_id=before_id,
            after_id=after_id,
        )
    except PermissionError as error:
        raise ToolError(str(error)) from None
    except ObjectDoesNotExist:
        raise ToolError("Project or snapshot not found.") from None
    except ValidationError as error:
        raise ToolError(str(error)) from None
    return ProjectMetricSnapshotComparison.model_validate(result)


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_scan_queue() -> ScanQueueStatus:
    """Read recorded queue capacity and delivery uncertainty, not worker health."""
    return ScanQueueStatus.model_validate(scan_services.get_scan_queue_status())


@server.tool(annotations=_INTELLIGENCE_WRITE)
@_close_idle_connection
def change_scan_schedule(
    asset_id: AssetId,
    enabled: StrictBool,
    confirm: StrictBool,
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
        _require_mcp_asset_access(asset_id, "operate")
        request = APIRequestFactory().post(
            "/internal-schedule/",
            {
                "enabled": enabled,
                "confirm": True,
                "source_fingerprint": source_fingerprint,
            },
            format="json",
        )
        force_authenticate(request, user=actor)
        view = AssetViewSet.as_view({"post": "scan_schedule"})
        response = view(request, pk=str(asset_id), audit_channel="MCP", require_mcp_permission=True)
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
        _require_mcp_asset_access(asset_id, "operate")
        if operation == "challenge":
            if method is None:
                raise ToolError("A challenge method is required.")
            target = web_targets.create_web_challenge(
                asset_id=asset_id, actor=actor, method=method, require_mcp_permission=True
            )
            return WebOwnershipResult(
                result="challenge",
                method=target.challenge_method,
                challenge=target.challenge,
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
        _require_mcp_asset_access(asset_id, "operate")
        target = ip_targets.set_ip_authorization(
            asset_id=asset_id,
            actor=actor,
            reference=reference,
            expected_revision=source_revision,
            enabled=operation == "authorize",
            require_mcp_permission=True,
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


@server.tool(
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
    )
)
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
            actor=actor,
            resource=resource,
            operation=operation,
            values=values,
            resource_id=resource_id,
            confirm=confirm,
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
        _require_mcp_scan_access(scan_id, "operate")
        operations: dict[str, Literal["cancel", "cancel_ip", "cancel_web"]] = {
            "queued": "cancel",
            "ip": "cancel_ip",
            "web": "cancel_web",
        }
        scan, status = scan_services.cancel_scan(
            scan_id=scan_id,
            actor=actor,
            operation=operations[operation],
            channel="MCP",
            confirm=confirm,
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


@server.tool(
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
    )
)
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


def _portfolio_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_portfolio_management:
        raise PermissionError("MCP portfolio administration is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff or not user.is_superuser:
        raise PermissionError("MCP superuser authentication failed.")
    return user


def _lock_portfolio_operator(actor: AbstractBaseUser) -> int:
    lock_mcp_permission("allow_portfolio_management")
    actor_id = actor.pk
    if not isinstance(actor_id, int) or not get_effective_config().mcp.enabled:
        raise PermissionDenied("MCP portfolio administration was revoked.")
    _lock_administrator(actor_id)
    if (
        not get_user_model()
        .objects.filter(pk=actor_id, is_active=True, is_staff=True, is_superuser=True)
        .exists()
    ):
        raise PermissionDenied("MCP superuser authorization was revoked.")
    return actor_id


def _required_portfolio_value[T](value: T | None, name: str) -> T:
    if value is None:
        raise ValueError(f"{name} is required.")
    return value


SBOMPermission = Literal[
    "allow_sbom_import",
    "allow_sbom_export",
    "allow_vex_import",
    "allow_vex_export",
]


def _sbom_operator(permission: SBOMPermission) -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not getattr(config, permission):
        raise PermissionError("MCP SBOM access is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff or not user.is_superuser:
        raise PermissionError("MCP superuser authentication failed.")
    return user


def _lock_sbom_operator(actor: AbstractBaseUser, permission: SBOMPermission) -> int:
    lock_mcp_permission(permission)
    actor_id = actor.pk
    if not isinstance(actor_id, int) or not get_effective_config().mcp.enabled:
        raise PermissionDenied("MCP SBOM access was revoked.")
    _lock_administrator(actor_id)
    if not get_user_model().objects.filter(pk=actor_id, is_staff=True).exists():
        raise PermissionDenied("MCP superuser authorization was revoked.")
    return actor_id


def _require_sbom_project_access(
    *, asset_id: int, permission: Literal["read", "operate", "export_sbom"]
) -> None:
    _require_mcp_asset_access(asset_id, permission)


def _sbom_tool[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    @wraps(func)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except (PermissionError, PermissionDenied):
            raise ToolError("MCP SBOM/VEX access is not authorized.") from None
        except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
            logger.error("MCP SBOM storage or configuration is unavailable.")
            raise ToolError("MCP SBOM/VEX access is unavailable.") from None
        except ObjectDoesNotExist:
            raise ToolError("SBOM import or portfolio resource not found.") from None
        except (ValidationError, SBOMValidationError):
            raise ToolError("Invalid SBOM import or unavailable original.") from None
        except VEXValidationError:
            raise ToolError("Invalid or untrusted VEX/VDR document.") from None
        except ImportConflict:
            raise ToolError("Idempotency key already belongs to another import.") from None
        except ImportQueueFull:
            raise ToolError("The SBOM import queue is full.") from None

    return wrapped


def _sbom_import_result(job: SBOMImport) -> dict[str, int | str | None]:
    return {
        "id": job.pk,
        "status": job.status,
        "error_code": job.error_code,
        "asset_id": job.asset_id,
        "project_version_id": job.project_version_id,
        "scan_run_id": job.scan_run_id,
        "checksum_sha256": job.checksum_sha256,
    }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_sbom_tool
def import_sbom(
    asset_id: AssetId,
    version_id: ReportId,
    format: Literal["cyclonedx", "spdx"],
    idempotency_key: str,
    confirm: StrictBool,
) -> dict[str, int | str | None]:
    """Import the SBOM at CICLOSEC_MCP_SBOM_PATH on the trusted MCP host."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_sbom_import")
    path = os.environ.get("CICLOSEC_MCP_SBOM_PATH")
    if not path:
        raise ToolError("Set CICLOSEC_MCP_SBOM_PATH in the trusted MCP host.")
    try:
        with open(path, "rb") as source:
            payload = source.read(MAX_SBOM_SIZE_BYTES + 1)
    except OSError:
        logger.error("Unable to read the configured MCP SBOM.")
        raise ToolError("Unable to read the configured SBOM.") from None
    if len(payload) > MAX_SBOM_SIZE_BYTES:
        raise ToolError("The configured SBOM exceeds the size limit.")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_sbom_import")
        _require_sbom_project_access(asset_id=asset_id, permission="operate")
        job = create_import(
            actor_id=actor_id,
            asset_id=asset_id,
            version_id=version_id,
            idempotency_key=idempotency_key,
            sbom_format=format,
            payload=payload,
            channel="MCP",
        )
        return _sbom_import_result(job)


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_sbom_tool
def list_sbom_imports(
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> dict[str, int | list[dict[str, int | str | None]]]:
    """List import statuses without returning SBOM contents."""
    actor = _sbom_operator("allow_sbom_import")
    with transaction.atomic():
        _lock_sbom_operator(actor, "allow_sbom_import")
        jobs = (
            SBOMImport.objects.defer("payload")
            .filter(asset_id__in=visible_assets(None).values("pk"))
            .order_by("-created_at", "-pk")
        )
        return {
            "total": jobs.count(),
            "limit": limit,
            "offset": offset,
            "items": [_sbom_import_result(job) for job in jobs[offset : offset + limit]],
        }


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_sbom_tool
def get_sbom_import(import_id: ReportId) -> dict[str, int | str | None]:
    """Read an SBOM import's status without returning its payload."""
    actor = _sbom_operator("allow_sbom_import")
    with transaction.atomic():
        _lock_sbom_operator(actor, "allow_sbom_import")
        job = (
            SBOMImport.objects.defer("payload")
            .filter(asset_id__in=visible_assets(None).values("pk"))
            .get(pk=import_id)
        )
        return _sbom_import_result(job)


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_sbom_tool
def cancel_sbom_import(import_id: ReportId, confirm: StrictBool) -> dict[str, bool]:
    """Cancel an unfinished SBOM import with explicit confirmation."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_sbom_import")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_sbom_import")
        job = SBOMImport.objects.filter(asset_id__in=visible_assets(None).values("pk")).get(
            pk=import_id
        )
        _require_sbom_project_access(asset_id=job.asset_id, permission="operate")
        cancel_import(actor_id=actor_id, import_id=import_id, channel="MCP")
        return {"cancelled": True}


@server.tool(annotations=_REPORT_WRITE, structured_output=False)
@_close_idle_connection
@_sbom_tool
def export_sbom_import(import_id: ReportId, confirm: StrictBool) -> CallToolResult:
    """Return a sensitive original SBOM after explicit confirmation and authorization."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_sbom_export")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_sbom_export")
        job = SBOMImport.objects.filter(asset_id__in=visible_assets(None).values("pk")).get(
            pk=import_id
        )
        _require_sbom_project_access(asset_id=job.asset_id, permission="export_sbom")
        content, checksum = download_import(actor_id=actor_id, import_id=import_id, channel="MCP")
        return CallToolResult(
            content=[
                EmbeddedResource(
                    resource=BlobResourceContents(
                        uri=f"urn:ciclosec:sbom-import:{import_id}",
                        mime_type="application/json",
                        blob=base64.b64encode(content).decode("ascii"),
                    )
                )
            ],
            structured_content={"checksum_sha256": checksum},
        )


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_sbom_tool
def import_vex(
    asset_id: AssetId,
    version_id: ReportId,
    profile: Literal["vex", "vdr"],
    confirm: StrictBool,
) -> dict[str, Any]:
    """Import a signed VEX/VDR document from CICLOSEC_MCP_VEX_PATH."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_vex_import")
    path = os.environ.get("CICLOSEC_MCP_VEX_PATH")
    if not path:
        raise ToolError("Set CICLOSEC_MCP_VEX_PATH in the trusted MCP host.")
    maximum = get_effective_config().vex.max_document_bytes
    try:
        with open(path, "rb") as source:
            payload = source.read(maximum + 1)
    except OSError:
        logger.error("Unable to read the configured MCP VEX/VDR document.")
        raise ToolError("Unable to read the configured VEX/VDR document.") from None
    if len(payload) > maximum:
        raise ToolError("The configured VEX/VDR document exceeds the size limit.")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_vex_import")
        _require_sbom_project_access(asset_id=asset_id, permission="operate")
        asset = Asset.objects.select_related("project").get(pk=asset_id)
        version = ProjectVersion.objects.select_related("project").get(pk=version_id)
        if (
            asset.project_id is None
            or asset.project_id != version.project_id
            or asset.project.archived
            or version.archived
        ):
            raise ToolError("Asset and active project version must share a project.")
        document, created = import_vex_document(
            project_version_id=version.pk,
            profile=profile,
            payload=payload,
            channel=VEXDocument.Channel.MCP,
            actor_id=actor_id,
        )
        return {**vex_document_result(document), "created": created}


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_sbom_tool
def list_vex_imports(
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> dict[str, int | list[dict[str, Any]]]:
    """List project-visible verified VEX/VDR imports without exposing raw documents."""
    actor = _sbom_operator("allow_vex_import")
    with transaction.atomic():
        _lock_sbom_operator(actor, "allow_vex_import")
        visible_project_ids = visible_assets(None).values_list("project_id", flat=True)
        documents = VEXDocument.objects.filter(project_id__in=visible_project_ids)
        return {
            "total": documents.count(),
            "limit": limit,
            "offset": offset,
            "items": [
                vex_document_result(item)
                for item in documents.order_by("-imported_at", "-pk")[offset : offset + limit]
            ],
        }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_sbom_tool
def review_vex_statement(
    statement_id: ReportId,
    status: Literal["accepted", "rejected"],
    rationale: str,
    confirm: StrictBool,
) -> dict[str, Any]:
    """Classify a verified provider claim as evidence without changing local triage."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_vex_import")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_vex_import")
        statement = VEXStatement.objects.select_related("document").get(pk=statement_id)
        require_project_permission(actor_id, statement.document.project_id, "operate")
        result = review_vex_statement_service(
            actor_id=actor_id,
            statement_id=statement_id,
            status=status,
            rationale=rationale,
        )
        return vex_statement_result(result)


@server.tool(annotations=_REPORT_WRITE, structured_output=False)
@_close_idle_connection
@_sbom_tool
def export_vex(
    project_id: ReportId,
    version_id: ReportId,
    statement_ids: list[ReportId],
    profile: Literal["vex", "vdr"],
    spec_version: Literal["1.4", "1.5", "1.6", "1.7"],
    confirm: StrictBool,
) -> CallToolResult:
    """Export explicitly selected, reviewed CycloneDX evidence as unsigned JSON."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_vex_export")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_vex_export")
        require_project_permission(actor_id, project_id, "export_vex")
        content, checksum = export_vex_document(
            actor_id=actor_id,
            project_id=project_id,
            project_version_id=version_id,
            statement_ids=statement_ids,
            profile=profile,
            spec_version=spec_version,
            channel=VEXDocument.Channel.MCP,
        )
        return CallToolResult(
            content=[
                EmbeddedResource(
                    resource=BlobResourceContents(
                        uri=f"urn:ciclosec:vex-export:{project_id}:{version_id}",
                        mime_type="application/vnd.cyclonedx+json",
                        blob=base64.b64encode(content).decode("ascii"),
                    )
                )
            ],
            structured_content={"checksum_sha256": checksum, "signature": "unsigned"},
        )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_sbom_licenses(
    asset_id: AssetId,
    scan_run_id: ScanRunId | None = None,
    limit: PageLimit = 100,
    offset: PageOffset = 0,
    status: LicenseStatus | None = None,
) -> SBOMLicensePage:
    """List declared license evidence and catalog provenance from an authorized SBOM."""
    return SBOMLicensePage.model_validate(
        inventory_services.list_asset_licenses(
            asset_id=asset_id,
            scan_run_id=scan_run_id,
            limit=limit,
            offset=offset,
            status=status,
            actor_id=current_project_actor_id(),
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_license_catalog() -> dict[str, object]:
    """Return the active SPDX catalog metadata, attribution and identifiers."""
    return inventory_services.get_license_catalog()


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_license_groups() -> dict[str, object]:
    """List configured license groups and their SPDX identifiers."""
    return {"items": inventory_services.list_license_groups()}


@server.tool(annotations=_REPORT_WRITE, structured_output=False)
@_close_idle_connection
@_sbom_tool
def export_sbom_licenses(
    asset_id: AssetId,
    scan_run_id: ScanRunId | None = None,
    confirm: StrictBool = False,
) -> CallToolResult:
    """Return a license inventory CSV after explicit confirmation and authorization."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _sbom_operator("allow_sbom_export")
    with transaction.atomic():
        actor_id = _lock_sbom_operator(actor, "allow_sbom_export")
        header, rows = inventory_services.export_asset_licenses(
            asset_id=asset_id,
            scan_run_id=scan_run_id,
            actor_id=actor_id,
            channel="MCP",
        )
        content = io.StringIO(newline="")
        writer = csv.writer(content)
        writer.writerow(header)
        writer.writerows(rows)
        csv_content = content.getvalue()
        return CallToolResult(
            content=[
                EmbeddedResource(
                    resource=TextResourceContents(
                        uri=f"urn:ciclosec:sbom-licenses:{asset_id}",
                        mime_type="text/csv",
                        text=csv_content,
                    )
                )
            ],
            structured_content={
                "asset_id": asset_id,
                "scan_run_id": scan_run_id,
                "row_count": len(rows),
            },
        )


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


def _portfolio_tool[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    @wraps(func)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except (PermissionError, PermissionDenied):
            raise ToolError("MCP portfolio administration is not authorized.") from None
        except (ValidationError, APIValidationError):
            raise ToolError("Invalid portfolio fields or unavailable assignment.") from None
        except ObjectDoesNotExist:
            raise ToolError("Portfolio resource not found.") from None
        except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
            logger.error("MCP portfolio administration storage or configuration is unavailable.")
            raise ToolError("MCP portfolio administration is unavailable.") from None
        except ValueError:
            raise ToolError("Required portfolio fields are missing or invalid.") from None

    return wrapped


def _workflow_tool[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    @wraps(func)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except (PermissionError, PermissionDenied):
            raise ToolError("MCP workflow access is not authorized.") from None
        except (ValidationError, ObjectDoesNotExist, ValueError, WorkflowSecretError):
            raise ToolError("Workflow, run, report, or confirmation is invalid.") from None
        except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
            logger.error("MCP workflow storage or configuration is unavailable.")
            raise ToolError("MCP workflows are unavailable.") from None

    return wrapped


def _workflow_operator() -> AbstractBaseUser:
    config = _mcp_config()
    if not config.enabled or not config.allow_workflow_execution:
        raise PermissionError("MCP workflow execution is disabled.")
    username = os.environ.get("CICLOSEC_MCP_ADMIN_USERNAME")
    password = os.environ.get("CICLOSEC_MCP_ADMIN_PASSWORD")
    if not username or not password:
        raise PermissionError("MCP administrator authentication is required.")
    user = authenticate(username=username, password=password)
    if user is None or not user.is_active or not user.is_staff or not user.is_superuser:
        raise PermissionError("MCP superuser authentication failed.")
    return user


def _lock_workflow_operator(actor: AbstractBaseUser) -> int:
    lock_mcp_permission("allow_workflow_execution")
    if not isinstance(actor.pk, int) or not get_effective_config().mcp.enabled:
        raise PermissionDenied("MCP workflow access was revoked.")
    _lock_administrator(actor.pk)
    if not get_user_model().objects.filter(pk=actor.pk, is_staff=True).exists():
        raise PermissionDenied("MCP workflow access was revoked.")
    return actor.pk


@server.tool(annotations=_INTELLIGENCE_WRITE)
@_close_idle_connection
@_workflow_tool
def run_workflow(
    alias: Annotated[str, Field(min_length=1, max_length=64)],
    confirm: StrictBool,
    secret_values: dict[str, str] | None = None,
) -> dict[str, object]:
    """Run the current workflow version by alias after explicit confirmation."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _workflow_operator()
    with transaction.atomic():
        actor_id = _lock_workflow_operator(actor)
        workflow = Workflow.objects.select_for_update().get(alias=alias)
        run = create_run(
            actor_id=actor_id,
            workflow_id=workflow.pk,
            channel="mcp",
            secret_values=secret_values,
        )
        return {
            "run_id": run.pk,
            "alias": workflow.alias,
            "version": run.version.number,
            "status": run.status,
        }


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_workflow_tool
def get_workflow_run(run_id: ReportId) -> dict[str, object]:
    """Get the status of an MCP workflow run belonging to this operator."""
    actor = _workflow_operator()
    with transaction.atomic():
        actor_id = _lock_workflow_operator(actor)
        run = WorkflowRun.objects.select_related("version__workflow").get(
            pk=run_id, requested_by_id=actor_id, channel=WorkflowRun.Channel.MCP
        )
        return {
            "run_id": run.pk,
            "alias": run.version.workflow.alias,
            "version": run.version.number,
            "status": run.status,
            "steps": list(run.steps.order_by("pk").values("step_id", "status", "attempts")),
        }


@server.tool(annotations=_REPORT_WRITE, structured_output=False)
@_close_idle_connection
@_workflow_tool
def get_workflow_run_report(
    run_id: ReportId, step_id: Annotated[str, Field(min_length=1, max_length=64)]
) -> CallToolResult:
    """Retrieve an unexpired report from this operator's MCP workflow run."""
    actor = _workflow_operator()
    with transaction.atomic():
        actor_id = _lock_workflow_operator(actor)
        lock_mcp_permission("allow_report_generation")
        WorkflowRun.objects.get(
            pk=run_id, requested_by_id=actor_id, channel=WorkflowRun.Channel.MCP
        )
        report = get_workflow_report(actor_id=actor_id, run_id=run_id, step_id=step_id)
        uri = f"urn:ciclosec:workflow:{run_id}:{step_id}"
        resource: BlobResourceContents | TextResourceContents
        if report.extension in {"pdf", "xlsx"}:
            resource = BlobResourceContents(
                uri=uri,
                mime_type=report.content_type,
                blob=base64.b64encode(report.content).decode("ascii"),
            )
        else:
            resource = TextResourceContents(
                uri=uri, mime_type=report.content_type, text=report.content.decode("utf-8")
            )
        return CallToolResult(content=[EmbeddedResource(resource=resource)])


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_portfolio_tool
def list_projects(
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> dict[str, int | list[dict[str, object]]]:
    """List project summaries through explicitly enabled MCP superuser administration."""
    actor = _portfolio_operator()
    with transaction.atomic():
        _lock_portfolio_operator(actor)
        projects = Project.objects.order_by("name", "pk")
        return {
            "total": projects.count(),
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": project.pk,
                    "name": project.name,
                    "parent_id": project.parent_id,
                    "archived": project.archived,
                }
                for project in projects[offset : offset + limit]
            ],
        }


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_portfolio_tool
def get_project(project_id: ReportId) -> dict[str, object]:
    """Read one project with versions, tags, and group grants."""
    actor = _portfolio_operator()
    with transaction.atomic():
        _lock_portfolio_operator(actor)
        project = Project.objects.get(pk=project_id)
        return {
            "id": project.pk,
            "name": project.name,
            "parent_id": project.parent_id,
            "archived": project.archived,
            "versions": list(
                ProjectVersion.objects.filter(project=project)
                .order_by("name", "pk")
                .values("id", "name", "archived")
            ),
            "tags": list(
                ProjectTag.objects.filter(projects=project)
                .order_by("name", "pk")
                .values("id", "name")
            ),
            "group_grants": list(
                ProjectGroupGrant.objects.filter(project=project)
                .order_by("group_id")
                .values("group_id", "can_read", "can_operate", "can_export_sbom", "can_export_vex")
            ),
        }


@server.tool(
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
    )
)
@_close_idle_connection
@_portfolio_tool
def manage_portfolio(
    operation: Literal[
        "create_project",
        "update_project",
        "create_version",
        "update_version",
        "save_tag",
        "delete_tag",
        "set_tag",
        "save_grant",
        "remove_grant",
        "assign_asset",
        "assign_scan_version",
    ],
    confirm: StrictBool,
    project_id: ReportId | None = None,
    name: str | None = None,
    parent_id: ReportId | None = None,
    archived: StrictBool | None = None,
    version_id: ReportId | None = None,
    tag_id: ReportId | None = None,
    group_id: ReportId | None = None,
    asset_id: AssetId | None = None,
    scan_id: ScanRunId | None = None,
    can_read: StrictBool | None = None,
    can_operate: StrictBool | None = None,
    can_export_sbom: StrictBool | None = None,
    can_export_vex: StrictBool | None = None,
    present: StrictBool | None = None,
) -> dict[str, object]:
    """Create or change project structure and access; every change requires confirmation."""
    if confirm is not True:
        raise ToolError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    with transaction.atomic():
        actor_id = _lock_portfolio_operator(actor)
        if operation in {"create_project", "update_project"}:
            project = portfolio_services.save_project(
                actor_id=actor_id,
                name=_required_portfolio_value(name, "name"),
                parent_id=parent_id,
                archived=(
                    False
                    if operation == "create_project" and archived is None
                    else _required_portfolio_value(archived, "archived")
                ),
                project_id=(
                    _required_portfolio_value(project_id, "project_id")
                    if operation == "update_project"
                    else None
                ),
                channel="MCP",
            )
            return {
                "id": project.pk,
                "name": project.name,
                "parent_id": project.parent_id,
                "archived": project.archived,
            }
        if operation == "create_version":
            version = portfolio_services.create_project_version(
                actor_id=actor_id,
                project_id=_required_portfolio_value(project_id, "project_id"),
                name=_required_portfolio_value(name, "name"),
                channel="MCP",
            )
            return {"id": version.pk, "project_id": version.project_id, "name": version.name}
        if operation == "update_version":
            version = portfolio_services.update_project_version(
                actor_id=actor_id,
                project_id=_required_portfolio_value(project_id, "project_id"),
                version_id=_required_portfolio_value(version_id, "version_id"),
                name=_required_portfolio_value(name, "name"),
                archived=_required_portfolio_value(archived, "archived"),
                channel="MCP",
            )
            return {
                "id": version.pk,
                "project_id": version.project_id,
                "name": version.name,
                "archived": version.archived,
            }
        if operation == "save_tag":
            tag = portfolio_services.save_tag(
                actor_id=actor_id,
                name=_required_portfolio_value(name, "name"),
                tag_id=tag_id,
                channel="MCP",
            )
            return {"id": tag.pk, "name": tag.name}
        if operation == "delete_tag":
            portfolio_services.delete_tag(
                actor_id=actor_id,
                tag_id=_required_portfolio_value(tag_id, "tag_id"),
                channel="MCP",
            )
            return {"deleted": True}
        if operation == "set_tag":
            tag = portfolio_services.set_project_tag(
                actor_id=actor_id,
                project_id=_required_portfolio_value(project_id, "project_id"),
                tag_id=_required_portfolio_value(tag_id, "tag_id"),
                present=_required_portfolio_value(present, "present"),
                channel="MCP",
            )
            return {"id": tag.pk, "name": tag.name, "project_id": project_id}
        if operation == "save_grant":
            grant = portfolio_services.set_group_grant(
                actor_id=actor_id,
                project_id=_required_portfolio_value(project_id, "project_id"),
                group_id=_required_portfolio_value(group_id, "group_id"),
                can_read=_required_portfolio_value(can_read, "can_read"),
                can_operate=_required_portfolio_value(can_operate, "can_operate"),
                can_export_sbom=_required_portfolio_value(can_export_sbom, "can_export_sbom"),
                can_export_vex=False if can_export_vex is None else can_export_vex,
                channel="MCP",
            )
            return {
                "id": grant.pk,
                "project_id": grant.project_id,
                "group_id": grant.group_id,
                "can_read": grant.can_read,
                "can_operate": grant.can_operate,
                "can_export_sbom": grant.can_export_sbom,
                "can_export_vex": grant.can_export_vex,
            }
        if operation == "remove_grant":
            portfolio_services.remove_group_grant(
                actor_id=actor_id,
                project_id=_required_portfolio_value(project_id, "project_id"),
                group_id=_required_portfolio_value(group_id, "group_id"),
                channel="MCP",
            )
            return {"removed": True}
        if operation == "assign_asset":
            asset = portfolio_services.assign_asset_project(
                actor_id=actor_id,
                asset_id=_required_portfolio_value(asset_id, "asset_id"),
                project_id=_required_portfolio_value(project_id, "project_id"),
                channel="MCP",
            )
            return {"asset_id": asset.pk, "project_id": asset.project_id}
        scan = portfolio_services.assign_scan_version(
            actor_id=actor_id,
            scan_id=_required_portfolio_value(scan_id, "scan_id"),
            version_id=_required_portfolio_value(version_id, "version_id"),
            channel="MCP",
        )
        return {"scan_id": scan.pk, "project_version_id": scan.project_version_id}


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
def list_private_advisories(
    project_id: Annotated[int, Field(gt=0)],
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> PrivateAdvisoryPage:
    """List private advisories visible to the authenticated project identity."""
    actor_id = current_project_actor_id()
    if actor_id is None:
        raise ToolError("An authenticated project reader is required.")
    try:
        result = private_advisory_services.list_private_advisories(
            actor_id=actor_id,
            project_id=project_id,
            limit=limit,
            offset=offset,
        )
    except PermissionError as error:
        raise ToolError(str(error)) from None
    except Project.DoesNotExist:
        raise ToolError("Project not found.") from None
    return PrivateAdvisoryPage.model_validate(result)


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
    return AuditPage.model_validate(
        account_services.list_audit(actor.pk, "MCP", kind=kind, limit=limit, offset=offset)
    )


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


@server.tool(
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
    )
)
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
            if (
                not get_user_model()
                .objects.select_for_update()
                .filter(pk=operator.pk, is_active=True, is_staff=True, is_superuser=True)
                .exists()
            ):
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
    include_licenses: bool = False,
    include_project_metrics: bool = False,
) -> CallToolResult:
    """Generate an audited report for one scan or an asset and optional period."""
    try:
        operator = _report_operator()
        if include_packages and format not in {"html", "pdf", "markdown", "xlsx"}:
            raise ReportError("Package details are only available in human-readable formats.")
        report = build_report(
            actor_id=operator.pk,
            scan_id=scan_id,
            asset_id=asset_id,
            start=start,
            end=end,
            affected_status=affected_status,
            include_packages=include_packages,
            include_evidence=include_evidence,
            include_licenses=include_licenses,
            include_project_metrics=include_project_metrics,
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
                include_licenses=include_licenses,
                include_project_metrics=include_project_metrics,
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
@_close_idle_connection
def list_assets(
    limit: PageLimit = 50,
    offset: PageOffset = 0,
    kind: str | None = None,
    enabled: bool | None = None,
    search: Annotated[str | None, Field(max_length=200)] = None,
) -> AssetPage:
    """List registered assets without exposing repository credentials or source metadata."""
    return AssetPage.model_validate(
        asset_services.list_assets(
            limit=limit, offset=offset, kind=kind, enabled=enabled, search=search
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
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
    if not visible_assets(None).filter(pk=asset_id).exists():
        raise ToolError("Asset source not found.")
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
    if not visible_assets(None).filter(pk=asset_id).exists():
        raise ToolError("No web target is registered for this asset.")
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
    if not visible_assets(None).filter(pk=asset_id).exists():
        raise ToolError("No IP target is registered for this asset.")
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
    if not visible_assets(None).filter(pk=asset_id).exists():
        raise ToolError("Web target not found.")
    if not WebTarget.objects.filter(asset_id=asset_id).exists():
        raise ToolError("Web target not found.")
    events = WebVerificationEvent.objects.filter(asset_id_snapshot=asset_id).order_by(
        "-created_at", "-id"
    )
    fields = (
        "id",
        "actor_id",
        "host",
        "source_revision",
        "method",
        "outcome",
        "created_at",
        "verified_until",
    )
    return WebVerificationHistory.model_validate(
        {
            "total": events.count(),
            "limit": limit,
            "offset": offset,
            "items": list(events.values(*fields)[offset : offset + limit]),
        }
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def list_ip_authorization_history(
    asset_id: AssetId, limit: PageLimit = 50, offset: PageOffset = 0
) -> IPAuthorizationHistory:
    """List recorded IP authorization events and scope fingerprints."""
    if not visible_assets(None).filter(pk=asset_id).exists():
        raise ToolError("IP target not found.")
    if not IPTarget.objects.filter(asset_id=asset_id).exists():
        raise ToolError("IP target not found.")
    events = IPAuthorizationEvent.objects.filter(asset_id_snapshot=asset_id).order_by(
        "-created_at", "-id"
    )
    fields = (
        "id",
        "actor_id",
        "address",
        "source_revision",
        "outcome",
        "reference",
        "scope_sha256",
        "created_at",
        "authorized_until",
    )
    return IPAuthorizationHistory.model_validate(
        {
            "total": events.count(),
            "limit": limit,
            "offset": offset,
            "items": list(events.values(*fields)[offset : offset + limit]),
        }
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_ip_authorization_event(
    asset_id: AssetId,
    event_id: ReportId,
) -> IPAuthorizationEventDetail:
    """Read the recorded IP scope, or null when an older event did not preserve it."""
    if not visible_assets(None).filter(pk=asset_id).exists():
        raise ToolError("IP target not found.")
    if not IPTarget.objects.filter(asset_id=asset_id).exists():
        raise ToolError("IP target not found.")
    event = (
        IPAuthorizationEvent.objects.filter(asset_id_snapshot=asset_id, pk=event_id)
        .values(
            "id",
            "actor_id",
            "address",
            "source_revision",
            "outcome",
            "reference",
            "scope_sha256",
            "created_at",
            "authorized_until",
            "scope",
        )
        .first()
    )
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
    scan = (
        visible_scans(None, queryset=ScanRun.objects.filter(scanner_name="tcp-inventory"))
        .filter(pk=scan_id)
        .first()
    )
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
    scan = (
        visible_scans(None, queryset=ScanRun.objects.filter(scanner_name="web-posture"))
        .filter(pk=scan_id)
        .first()
    )
    if scan is None:
        raise ToolError("No web scan is registered for this identifier.")
    try:
        checks = web_checks_for_scan(scan)
    except ReportError:
        raise ToolError("Web check results are invalid.") from None
    return WebCheckResults(scan_id=scan_id, checks=checks)


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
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
    page = ScanRunPage.model_validate(
        scan_services.list_scan_history(
            asset_id=None,
            scan_id=scan_id,
            limit=1,
            offset=0,
        )
    )
    if not page.items:
        raise ToolError("Scan not found.")
    return page.items[0]


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_scan_coverage(scan_id: ScanRunId) -> ScanCoverage:
    """Read sanitized coverage, duration and version for each recorded scanner."""
    scan = visible_scans(None).filter(pk=scan_id).first()
    if scan is None:
        raise ToolError("Scan not found.")
    try:
        return ScanCoverage.model_validate(
            {
                "scan_id": scan_id,
                "sources": scan_services.scan_source_executions(scan),
            }
        )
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
        _require_mcp_asset_access(asset_id, "operate")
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
@_close_idle_connection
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
@_close_idle_connection
def list_sbom_services(
    asset_id: AssetId,
    scan_run_id: ScanRunId | None = None,
    limit: PageLimit = 100,
    offset: PageOffset = 0,
    include_endpoints: StrictBool = False,
) -> ServicePage:
    """List services from an authorized SBOM, redacting sensitive URLs by default."""
    return ServicePage.model_validate(
        inventory_services.list_asset_services(
            asset_id=asset_id,
            scan_run_id=scan_run_id,
            limit=limit,
            offset=offset,
            include_endpoints=include_endpoints,
            actor_id=current_project_actor_id(),
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def search_component_impact(
    purl: Annotated[str | None, Field(max_length=512)] = None,
    name: Annotated[str | None, Field(max_length=512)] = None,
    version: Annotated[str | None, Field(max_length=512)] = None,
    vulnerability: Annotated[str | None, Field(max_length=512)] = None,
    limit: PageLimit = 25,
    offset: PageOffset = 0,
) -> ComponentImpactPage:
    """Search authorized SBOM occurrences by package identity or vulnerability."""
    if not any(value and value.strip() for value in (purl, name, version, vulnerability)):
        raise ToolError("At least one component or vulnerability filter is required.")
    return ComponentImpactPage.model_validate(
        finding_services.search_component_impact(
            purl=purl,
            name=name,
            version=version,
            vulnerability=vulnerability,
            limit=limit,
            offset=offset,
            actor_id=current_project_actor_id(),
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def get_sbom_dependency_graph(
    sbom_document_id: Annotated[int, Field(gt=0)],
    max_depth: Annotated[int, Field(ge=0, le=10)] = 3,
    max_nodes: Annotated[int, Field(ge=1, le=500)] = 200,
) -> SBOMGraphPage:
    """Read a bounded dependency graph for an authorized SBOM document."""
    return SBOMGraphPage.model_validate(
        inventory_services.get_sbom_dependency_graph(
            sbom_document_id=sbom_document_id,
            max_depth=max_depth,
            max_nodes=max_nodes,
            actor_id=current_project_actor_id(),
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
def compare_sbom_inventories(
    before_sbom_document_id: Annotated[int, Field(gt=0)],
    after_sbom_document_id: Annotated[int, Field(gt=0)],
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> SBOMComparePage:
    """Compare two authorized SBOM inventories and report deterministic changes."""
    return SBOMComparePage.model_validate(
        inventory_services.compare_sbom_inventories(
            before_sbom_document_id=before_sbom_document_id,
            after_sbom_document_id=after_sbom_document_id,
            limit=limit,
            offset=offset,
            actor_id=current_project_actor_id(),
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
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
@_close_idle_connection
def get_finding(finding_id: FindingId) -> FindingSummary:
    """Read one redacted finding and its human review history by ID."""
    page = FindingPage.model_validate(
        finding_services.list_finding_summaries(
            asset_id=None,
            affected_status=None,
            finding_id=finding_id,
            limit=1,
            offset=0,
        )
    )
    if not page.items:
        raise ToolError("Finding not found.")
    return page.items[0]


@server.tool(annotations=_FINDING_DECISION_WRITE)
@_close_idle_connection
def review_finding(
    finding_id: FindingId,
    status: FindingDecisionStatus,
    reason: Annotated[str, Field(min_length=1, max_length=4000)],
    confirm: StrictBool,
    assignee_id: Annotated[int | None, Field(gt=0)] = None,
    justification_type: FindingJustificationType = "other",
    comment: Annotated[str, Field(max_length=4000)] = "",
    expires_at: datetime | None = None,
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
        _require_mcp_finding_access(finding_id, "operate")
        decision = finding_services.review_finding(
            finding_id=finding_id,
            status=status,
            reason=reason,
            actor=operator,
            assignee=assignee,
            justification_type=justification_type,
            comment=comment,
            expires_at=expires_at,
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
        justification_type=decision.justification_type,
        comment=decision.comment,
        expires_at=decision.expires_at,
        is_expired=(decision.expires_at is not None and decision.expires_at <= timezone.now()),
        is_inherited=False,
        identity_id=decision.identity_id,
        updated_at=decision.updated_at,
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_portfolio_tool
def list_security_policies(
    limit: PageLimit = 50,
    offset: PageOffset = 0,
) -> dict[str, object]:
    """List policy definitions and their immutable versions for an administrator."""
    actor = _portfolio_operator()
    with transaction.atomic():
        _lock_portfolio_operator(actor)
        queryset = SecurityPolicy.objects.prefetch_related("versions").order_by("id")
        return {
            "total": queryset.count(),
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "id": policy.pk,
                    "name": policy.name,
                    "scope": policy.scope,
                    "project_id": policy.project_id,
                    "tag_id": policy.tag_id,
                    "enabled": policy.enabled,
                    "versions": list(
                        policy.versions.order_by("-version").values("id", "version", "created_at")
                    ),
                }
                for policy in queryset[offset : offset + limit]
            ],
        }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def create_security_policy(
    name: Annotated[str, Field(min_length=1, max_length=128)],
    scope: Literal["global", "project", "tag"],
    rules: dict[str, object],
    confirm: StrictBool,
    project_id: Annotated[int | None, Field(gt=0)] = None,
    tag_id: Annotated[int | None, Field(gt=0)] = None,
) -> dict[str, object]:
    """Create and audit version 1 of a declarative policy after confirmation."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    _lock_portfolio_operator(actor)
    if actor.pk is None:
        raise PermissionError("MCP administrator authorization was revoked.")
    policy, version = policy_services.create_policy(
        actor_id=actor.pk,
        name=name,
        scope=scope,
        project_id=project_id,
        tag_id=tag_id,
        rules=rules,
    )
    return {
        "id": policy.pk,
        "name": policy.name,
        "scope": policy.scope,
        "project_id": policy.project_id,
        "tag_id": policy.tag_id,
        "enabled": policy.enabled,
        "version_id": version.pk,
        "version": version.version,
        "rules": version.rules,
    }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def create_security_policy_version(
    policy_id: Annotated[int, Field(gt=0)],
    rules: dict[str, object],
    confirm: StrictBool,
) -> dict[str, object]:
    """Create an immutable, audited next version of a policy."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    _lock_portfolio_operator(actor)
    if actor.pk is None:
        raise PermissionError("MCP administrator authorization was revoked.")
    version = policy_services.create_policy_version(
        actor_id=actor.pk,
        policy_id=policy_id,
        rules=rules,
    )
    return {
        "id": version.pk,
        "policy_id": version.policy_id,
        "version": version.version,
        "rules": version.rules,
        "created_at": version.created_at,
    }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def set_security_policy_enabled(
    policy_id: Annotated[int, Field(gt=0)],
    enabled: StrictBool,
    confirm: StrictBool,
) -> dict[str, object]:
    """Enable or disable a policy after explicit administrative confirmation."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    _lock_portfolio_operator(actor)
    if actor.pk is None:
        raise PermissionError("MCP administrator authorization was revoked.")
    policy = policy_services.set_policy_enabled(
        actor_id=actor.pk,
        policy_id=policy_id,
        enabled=enabled,
    )
    return {
        "id": policy.pk,
        "name": policy.name,
        "enabled": policy.enabled,
    }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def create_security_policy_exception(
    policy_version_id: Annotated[int, Field(gt=0)],
    rule_id: Annotated[str, Field(min_length=1, max_length=64)],
    scope: Literal["project", "asset", "component"],
    reason: Annotated[str, Field(min_length=8, max_length=2000)],
    expires_at: datetime,
    confirm: StrictBool,
    project_id: Annotated[int | None, Field(gt=0)] = None,
    asset_id: Annotated[int | None, Field(gt=0)] = None,
    component_purl: Annotated[str, Field(max_length=2048)] = "",
) -> dict[str, object]:
    """Create an audited, expiring exception for one policy rule and scope."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    _lock_portfolio_operator(actor)
    if actor.pk is None:
        raise PermissionError("MCP administrator authorization was revoked.")
    exception = policy_services.create_policy_exception(
        actor_id=actor.pk,
        policy_version_id=policy_version_id,
        rule_id=rule_id,
        scope=scope,
        reason=reason,
        expires_at=expires_at,
        project_id=project_id,
        asset_id=asset_id,
        component_purl=component_purl,
    )
    return {
        "id": exception.pk,
        "policy_version_id": exception.policy_version_id,
        "rule_id": exception.rule_id,
        "scope": exception.scope,
        "project_id": exception.project_id,
        "asset_id": exception.asset_id,
        "component_purl": exception.component_purl,
        "reason": exception.reason,
        "expires_at": exception.expires_at,
    }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def revoke_security_policy_exception(
    exception_id: Annotated[int, Field(gt=0)],
    confirm: StrictBool,
) -> dict[str, object]:
    """Revoke an existing policy exception and record the actor and time."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    _lock_portfolio_operator(actor)
    if actor.pk is None:
        raise PermissionError("MCP administrator authorization was revoked.")
    exception = policy_services.revoke_policy_exception(
        actor_id=actor.pk,
        exception_id=exception_id,
    )
    return {
        "id": exception.pk,
        "policy_version_id": exception.policy_version_id,
        "rule_id": exception.rule_id,
        "revoked_at": exception.revoked_at,
    }


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def reevaluate_security_policy(
    policy_id: Annotated[int, Field(gt=0)],
    confirm: StrictBool,
    after_scan_run_id: Annotated[int, Field(ge=0)] = 0,
    limit: Annotated[int, Field(ge=1, le=100)] = 50,
) -> dict[str, object]:
    """Reevaluate one bounded scan batch after policy, SBOM, or intelligence changes."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    actor = _portfolio_operator()
    _lock_portfolio_operator(actor)
    if actor.pk is None:
        raise PermissionError("MCP administrator authorization was revoked.")
    return policy_services.reevaluate_policy_batch(
        actor_id=actor.pk,
        policy_id=policy_id,
        after_scan_run_id=after_scan_run_id,
        limit=limit,
    )


@server.tool(annotations=_REPORT_WRITE)
@_close_idle_connection
@_portfolio_tool
def simulate_policy_evaluation(
    asset_id: AssetId,
    scan_run_id: ScanRunId,
) -> PolicyEvaluationResult:
    """Evaluate the current policy versions for an authorized asset scan."""
    _require_mcp_asset_access(asset_id, "operate")
    return PolicyEvaluationResult.model_validate(
        policy_services.evaluate_scan_policies(
            asset_id=asset_id,
            scan_run_id=scan_run_id,
            actor_id=current_project_actor_id(),
            permission="operate",
        )
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_portfolio_tool
def list_policy_evaluations(asset_id: AssetId) -> PolicyEvaluationPage:
    """List visible policy evaluations for one authorized asset."""
    _require_mcp_asset_access(asset_id, "read")
    queryset = (
        SecurityPolicyEvaluation.objects.filter(asset_id=asset_id)
        .select_related("policy_version__policy", "scan_run")
        .order_by("-created_at", "-pk")
    )
    return PolicyEvaluationPage.model_validate(
        {
            "total": queryset.count(),
            "items": [policy_services.serialize_evaluation(item) for item in queryset[:100]],
        }
    )


@server.tool(annotations=_READ_ONLY)
@_close_idle_connection
@_portfolio_tool
def list_policy_violations(
    asset_id: Annotated[int | None, Field(gt=0)] = None,
    limit: PageLimit = 50,
    offset: PageOffset = 0,
    outcome: Literal["pass", "warn", "fail", "unknown"] | None = None,
    state: Literal["clear", "triggered", "unknown", "excepted"] | None = None,
    review_status: Literal[
        "open",
        "assigned",
        "accepted_risk",
        "false_positive",
        "closed",
        "unreviewed",
        "expired",
    ]
    | None = None,
) -> PolicyViolationPage:
    """List filtered policy violations visible to the current project operator."""
    actor_id = current_project_actor_id()
    if actor_id is None:
        raise PermissionError("MCP project access is not authorized.")
    if asset_id is not None:
        _require_mcp_asset_access(asset_id, "read")
        queryset = SecurityPolicyViolation.objects.filter(evaluation__asset_id=asset_id)
    else:
        queryset = SecurityPolicyViolation.objects.filter(
            evaluation__asset_id__in=visible_assets(actor_id).values("pk")
        )
    queryset = (
        queryset.select_related(
            "evaluation__policy_version__policy",
            "evaluation__scan_run",
            "review__assignee",
            "review__decided_by",
        )
        .prefetch_related(
            Prefetch(
                "review_events",
                queryset=PolicyViolationReviewEvent.objects.select_related(
                    "actor", "assignee"
                ).order_by("-created_at", "-pk")[:20],
                to_attr="recent_review_events",
            )
        )
        .order_by("-evaluation__created_at", "rule_id", "-pk")
    )
    if outcome is not None:
        queryset = queryset.filter(outcome=outcome)
    if state is not None:
        queryset = queryset.filter(state=state)
    if review_status == "unreviewed":
        queryset = queryset.filter(review__isnull=True)
    elif review_status == "expired":
        queryset = queryset.filter(review__expires_at__lte=timezone.now())
    elif review_status is not None:
        queryset = queryset.filter(review__status=review_status).filter(
            Q(review__expires_at__isnull=True) | Q(review__expires_at__gt=timezone.now())
        )
    total = queryset.count()
    items = []
    for violation in queryset[offset : offset + limit]:
        review = getattr(violation, "review", None)
        review_record = None
        if review is not None:
            review_record = {
                "status": review.status,
                "effective_status": review.effective_status,
                "justification_type": review.justification_type,
                "reason": review.reason,
                "comment": review.comment,
                "assignee_id": review.assignee_id,
                "decided_by_id": review.decided_by_id,
                "expires_at": review.expires_at,
                "is_expired": review.is_expired,
                "updated_at": review.updated_at,
            }
        items.append(
            {
                "id": violation.pk,
                "evaluation_id": violation.evaluation_id,
                "asset_id": asset_id,
                "policy_id": violation.evaluation.policy_version.policy_id,
                "policy_name": violation.evaluation.policy_version.policy.name,
                "policy_version": violation.evaluation.policy_version.version,
                "scan_run_id": violation.evaluation.scan_run_id,
                "rule_id": violation.rule_id,
                "outcome": violation.outcome,
                "state": violation.state,
                "evidence": violation.evidence,
                "review": review_record,
                "review_events": [
                    {
                        "event_type": event.event_type,
                        "status": event.status,
                        "justification_type": event.justification_type,
                        "reason": event.reason,
                        "comment": event.comment,
                        "assignee_id": event.assignee_id,
                        "actor_id": event.actor_id,
                        "expires_at": event.expires_at,
                        "created_at": event.created_at,
                    }
                    for event in violation.recent_review_events
                ],
            }
        )
    return PolicyViolationPage.model_validate(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": items,
        }
    )


@server.tool(annotations=_FINDING_DECISION_WRITE)
@_close_idle_connection
def review_policy_violation(
    violation_id: Annotated[int, Field(gt=0)],
    status: FindingDecisionStatus,
    reason: Annotated[str, Field(min_length=1, max_length=4000)],
    confirm: StrictBool,
    justification_type: FindingJustificationType = "other",
    comment: Annotated[str, Field(max_length=4000)] = "",
    assignee_id: Annotated[int | None, Field(gt=0)] = None,
    expires_at: datetime | None = None,
) -> PolicyViolationReviewResult:
    """Record an auditable policy-violation review after explicit confirmation."""
    if confirm is not True:
        raise ValueError("Explicit confirmation is required.")
    operator = _finding_decision_operator()
    try:
        violation = SecurityPolicyViolation.objects.select_related("evaluation__asset").get(
            pk=violation_id
        )
    except SecurityPolicyViolation.DoesNotExist:
        raise ValueError("Policy violation not found.") from None
    _require_mcp_asset_access(violation.evaluation.asset_id, "operate")
    assignee = None
    if assignee_id is not None:
        assignee = get_user_model().objects.filter(pk=assignee_id, is_active=True).first()
        if assignee is None:
            raise ValueError("Assignee is not valid.")
    try:
        review = finding_services.review_policy_violation(
            violation_id=violation_id,
            status=status,
            reason=reason,
            actor=operator,
            assignee=assignee,
            justification_type=justification_type,
            comment=comment,
            expires_at=expires_at,
            require_staff=True,
            require_mcp_permission=True,
        )
    except finding_services.FindingDecisionError as error:
        raise ValueError(str(error)) from None
    except PermissionDenied:
        raise PermissionError("MCP administrator authorization was revoked.") from None
    except (DatabaseError, ConfigurationError, ConfigurationState.DoesNotExist):
        raise RuntimeError("The policy violation review could not be recorded.") from None
    return PolicyViolationReviewResult(
        violation_id=violation_id,
        status=review.status,
        justification_type=review.justification_type,
        reason=review.reason,
        comment=review.comment,
        assignee_id=review.assignee_id,
        decided_by_id=review.decided_by_id,
        expires_at=review.expires_at,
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
