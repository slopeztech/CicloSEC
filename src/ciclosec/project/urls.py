"""URL routes for CicloSec."""

from django.http import HttpResponse
from django.urls import include, path
from drf_spectacular.views import SpectacularJSONAPIView
from rest_framework.permissions import AllowAny
from rest_framework.routers import DefaultRouter

from ciclosec.assets.api.views import (
    AssetViewSet,
    ContainerImageViewSet,
    IPTargetViewSet,
    RepositoryViewSet,
    WebTargetViewSet,
)
from ciclosec.common.api import ConfigurationAPIView
from ciclosec.findings.api.views import FindingViewSet
from ciclosec.intelligence.api import ManualSyncView, ProviderDetailsView
from ciclosec.project.account_api import (
    AccountsView,
    AccountView,
    AuditView,
    GroupsView,
    GroupView,
    PasswordView,
    PermissionsView,
)
from ciclosec.project.admin import admin_site
from ciclosec.scans.api.views import ScanRunViewSet
from ciclosec.scans.report_http import (
    ReportAPIView,
    ReportHistoryDetailAPIView,
    ReportHistoryListAPIView,
)

router = DefaultRouter()
router.register("assets", AssetViewSet)
router.register("repositories", RepositoryViewSet)
router.register("container-images", ContainerImageViewSet)
router.register("web-targets", WebTargetViewSet)
router.register("ip-targets", IPTargetViewSet)
router.register("scans", ScanRunViewSet)
router.register("findings", FindingViewSet)


def api_docs(request: object) -> HttpResponse:
    return HttpResponse(
        """<!doctype html><html lang="es"><head><meta charset="utf-8">
        <title>CicloSec API</title></head><body>
        <h1>CicloSec API</h1>
        <p><a href="/api/openapi.json">Contrato OpenAPI JSON</a></p>
        <p>Ejemplos:</p>
        <pre>GET /api/assets/?limit=50&amp;offset=0
GET /api/scans/?asset=1&amp;status=partial&amp;limit=25&amp;offset=0
GET /api/findings/?asset=1&amp;affected_status=pending_verification&amp;limit=25&amp;offset=0
POST /api/findings/364/decision/
-d '{"status":"false_positive","reason":"Verified test fixture","assignee":1}'
</pre></body></html>""",
        content_type="text/html",
    )


urlpatterns = [
    path("admin/", admin_site.urls),
    path("", include("ciclosec.web.urls")),
    path("api/intelligence/sync/", ManualSyncView.as_view(), name="intelligence-sync"),
    path(
        "api/intelligence/providers/<str:provider>/", ProviderDetailsView.as_view(),
        name="api-intelligence-provider",
    ),
    path("api/configuration/", ConfigurationAPIView.as_view(), name="api-configuration"),
    path("api/admin/accounts/", AccountsView.as_view(), name="api-admin-accounts"),
    path("api/admin/accounts/<int:pk>/", AccountView.as_view(), name="api-admin-account"),
    path(
        "api/admin/accounts/<int:pk>/password/", PasswordView.as_view(), name="api-admin-password"
    ),
    path("api/admin/groups/", GroupsView.as_view(), name="api-admin-groups"),
    path("api/admin/groups/<int:pk>/", GroupView.as_view(), name="api-admin-group"),
    path("api/admin/permissions/", PermissionsView.as_view(), name="api-admin-permissions"),
    path("api/admin/audit/", AuditView.as_view(), name="api-admin-audit"),
    path("api/reports/", ReportAPIView.as_view(), name="api-reports"),
    path("api/report-history/", ReportHistoryListAPIView.as_view(), name="api-report-history"),
    path(
        "api/report-history/<int:pk>/", ReportHistoryDetailAPIView.as_view(),
        name="api-report-history-detail",
    ),
    path(
        "api/openapi.json",
        SpectacularJSONAPIView.as_view(authentication_classes=[], permission_classes=[AllowAny]),
        name="api-openapi",
    ),
    path("api/docs/", api_docs, name="api-docs"),
    path("api/", include(router.urls)),
]
