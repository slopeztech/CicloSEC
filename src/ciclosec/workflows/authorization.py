"""Revalidate delegated workflow actions against current MCP permissions."""

from typing import Literal

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied

from ciclosec.assets.ci_identities import lock_ci_identity
from ciclosec.common.config import McpConfig
from ciclosec.common.settings_service import get_effective_config
from ciclosec.workflows.models import WorkflowApproval, WorkflowRun

Action = Literal[
    "scan", "sync_intelligence", "report", "create_user", "set_user_active",
    "manage_secret", "evaluate_policy"
]


def workflow_action_allowed(run: WorkflowRun, action: Action) -> bool:
    if run.channel == WorkflowRun.Channel.CI:
        if (
            run.ci_identity_id is None
            or run.ci_approval_id is None
            or run.ci_credential_revision is None
            or run.version.number != run.version.workflow.revision
        ):
            return False
        try:
            identity = lock_ci_identity(
                run.ci_identity_id,
                run.version.workflow.project_id,
                "execute_workflow",
                revision=run.ci_credential_revision,
            )
        except PermissionDenied:
            return False
        if action == "create_user" and not identity.can_create_workflow_users:
            return False
        if action == "set_user_active" and not identity.can_manage_workflow_users:
            return False
        if action == "manage_secret" and not identity.can_manage_workflow_secrets:
            return False
        if action == "evaluate_policy" and not identity.can_evaluate_policy:
            return False
        return WorkflowApproval.objects.filter(
            pk=run.ci_approval_id,
            version_id=run.version_id,
            identity_id=run.ci_identity_id,
            identity_revision=run.ci_credential_revision,
            approved_by_id=run.requested_by_id,
            approved_by__is_active=True,
            approved_by__is_superuser=True,
        ).exists()
    if run.channel != WorkflowRun.Channel.MCP:
        return True
    config: McpConfig = get_effective_config().mcp
    return (
        config.enabled
        and config.allow_workflow_execution
        and get_user_model()
        .objects.filter(pk=run.requested_by_id, is_active=True, is_staff=True, is_superuser=True)
        .exists()
        and {
            "scan": config.allow_run_scan,
            "sync_intelligence": config.allow_intelligence_sync,
            "report": config.allow_report_generation,
            "create_user": config.allow_account_management,
            "set_user_active": config.allow_account_management,
            "manage_secret": config.allow_secret_management,
            "evaluate_policy": config.allow_policy_evaluation,
        }[action]
    )
