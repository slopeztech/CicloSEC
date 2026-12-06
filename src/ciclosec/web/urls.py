"""Routes for the server-rendered dashboard and its API."""

from django.contrib.auth import views as auth_views
from django.urls import path

from ciclosec.scans.report_http import reports_delete, reports_page, reports_render
from ciclosec.web import pages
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
    path("findings/<int:pk>/", pages.finding_detail, name="web-finding-detail"),
    path("findings/<int:pk>/review/", pages.review_finding_view, name="review-finding"),
    path("sbom/", pages.sbom, name="sbom"),
    path("history/", pages.history, name="history"),
    path("history/<int:pk>/", pages.scan_detail, name="web-scan-detail"),
    path("history/<int:pk>/cancel/", pages.cancel_queued_scan, name="cancel-queued-scan"),
    path("reports/", reports_page, name="reports"),
    path("reports/render/", reports_render, name="report-render"),
    path("reports/<int:pk>/delete/", reports_delete, name="report-delete"),
    path("intelligence/", pages.intelligence, name="intelligence"),
    path("intelligence/update/", pages.request_intelligence_update, name="intelligence-update"),
    path(
        "intelligence/<str:provider>/",
        pages.intelligence_provider,
        name="intelligence-provider",
    ),
    path("integrations/", pages.integrations, name="integrations"),
    path("settings/", pages.configuration, name="settings"),
]
