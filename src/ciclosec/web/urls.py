"""Routes for the server-rendered dashboard and its API."""

from django.contrib.auth import views as auth_views
from django.urls import path

from ciclosec.scans.report_http import reports_delete, reports_page, reports_render
from ciclosec.web import (
    pages,
    policies,
    portfolio,
    preferences,
    private_advisories,
    sbom_imports,
    trends,
    vex,
    workflows,
)
from ciclosec.web.api import DashboardSummaryView
from ciclosec.web.live import live_events
from ciclosec.web.navigation import navigation_counts
from ciclosec.web.views import dashboard

urlpatterns = [
    path(
        "accounts/login/",
        auth_views.LoginView.as_view(
            template_name="web/login.html",
            redirect_authenticated_user=True,
        ),
        name="login",
    ),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("api/dashboard/", DashboardSummaryView.as_view(), name="api-dashboard"),
    path("api/navigation-counts/", navigation_counts, name="navigation-counts"),
    path("events/dashboard/", live_events, name="dashboard-events"),
    path("", dashboard, name="dashboard"),
    path("assets/", pages.assets, name="assets"),
    path("assets/new/", pages.asset_edit, name="asset-create"),
    path("assets/<int:pk>/", pages.asset_detail, name="web-asset-detail"),
    path("assets/<int:pk>/edit/", pages.asset_edit, name="asset-edit"),
    path("assets/<int:pk>/scan/", pages.request_scan, name="request-scan"),
    path("assets/<int:pk>/openapi/", pages.web_target_openapi, name="web-target-openapi"),
    path(
        "assets/<int:pk>/ip-authorization/", pages.ip_target_authorization,
        name="ip-authorization",
    ),
    path("assets/<int:pk>/schedule/", pages.change_scan_schedule, name="change-scan-schedule"),
    path(
        "assets/<int:pk>/verification/<str:operation>/",
        pages.web_target_verification,
        name="web-target-verification",
    ),
    path("findings/", pages.findings, name="findings"),
    path("policies/", policies.policy_reviews, name="policy-reviews"),
    path("findings/<int:pk>/", pages.finding_detail, name="web-finding-detail"),
    path("findings/<int:pk>/review/", pages.review_finding_view, name="review-finding"),
    path("sbom/", pages.sbom, name="sbom"),
    path("vex/", vex.vex_page, name="vex"),
    path("vex/import/", vex.vex_import, name="vex-import"),
    path("vex/export/", vex.vex_export, name="vex-export"),
    path("vex/issuers/", vex.vex_add_issuer, name="vex-issuer-add"),
    path("vex/issuers/<int:pk>/revoke/", vex.vex_revoke_issuer, name="vex-issuer-revoke"),
    path("vex/statements/<int:pk>/review/", vex.vex_statement_review, name="vex-statement-review"),
    path("sbom/imports/", sbom_imports.imports_page, name="sbom-imports"),
    path(
        "sbom/imports/<int:pk>/cancel/", sbom_imports.cancel_import_view,
        name="sbom-import-cancel",
    ),
    path(
        "sbom/imports/<int:pk>/original/", sbom_imports.download_import_view,
        name="sbom-import-original",
    ),
    path("history/", pages.history, name="history"),
    path("history/<int:pk>/", pages.scan_detail, name="web-scan-detail"),
    path("history/<int:pk>/cancel/", pages.cancel_queued_scan, name="cancel-queued-scan"),
    path("reports/", reports_page, name="reports"),
    path("reports/render/", reports_render, name="report-render"),
    path("reports/<int:pk>/delete/", reports_delete, name="report-delete"),
    path("intelligence/", pages.intelligence, name="intelligence"),
    path(
        "private-advisories/",
        private_advisories.private_advisories_page,
        name="private-advisories",
    ),
    path("intelligence/update/", pages.request_intelligence_update, name="intelligence-update"),
    path("intelligence/tools/check/", pages.request_tool_release_check, name="tool-release-check"),
    path(
        "intelligence/<str:provider>/",
        pages.intelligence_provider,
        name="intelligence-provider",
    ),
    path("integrations/", pages.integrations, name="integrations"),
    path("settings/", pages.configuration, name="settings"),
    path("settings/interface/", preferences.interface_preferences, name="interface-preferences"),
    path("portfolio/", portfolio.portfolio, name="portfolio"),
    path("workflows/", workflows.workflows_page, name="workflows"),
    path("workflows/new/", workflows.workflow_edit, name="workflow-create"),
    path("workflows/<int:pk>/edit/", workflows.workflow_edit, name="workflow-edit"),
    path("workflows/<int:pk>/run/", workflows.workflow_run, name="workflow-run"),
    path("workflows/<int:pk>/schedule/", workflows.workflow_schedule, name="workflow-schedule"),
    path(
        "workflows/<int:pk>/approve-ci/",
        workflows.workflow_approve_ci,
        name="workflow-approve-ci",
    ),
    path(
        "workflows/runs/<int:run_id>/steps/<str:step_id>/uncertain/",
        workflows.workflow_mark_uncertain,
        name="workflow-mark-uncertain",
    ),
    path(
        "workflows/runs/<int:run_id>/reports/<str:step_id>/",
        workflows.workflow_report,
        name="workflow-report",
    ),
    path("trends/", trends.project_trends, name="project-trends"),
]
