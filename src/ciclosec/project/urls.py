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
from ciclosec.assets.ci_api import CIIdentitiesView, CIIdentityRevokeView, CIIdentityRotateView
from ciclosec.assets.metrics_api import (
    ProjectMetricBadgeAPIView,
    ProjectMetricSnapshotCollectionAPIView,
    ProjectMetricSnapshotCompareAPIView,
)
from ciclosec.assets.portfolio_api import (
    AssetProjectView,
    ProjectGroupGrantsView,
    ProjectGroupGrantView,
    ProjectsView,
    ProjectTagAssignmentsView,
    ProjectTagAssignmentView,
    ProjectTagsView,
    ProjectTagView,
    ProjectVersionsView,
    ProjectVersionView,
    ProjectView,
    ScanVersionView,
)
from ciclosec.common.api import ConfigurationAPIView
from ciclosec.findings.api.policies import (
    CIPolicyEvaluationAPIView,
    PolicyCollectionAPIView,
    PolicyEnableAPIView,
    PolicyEvaluationAPIView,
    PolicyEvaluationListAPIView,
    PolicyExceptionAPIView,
    PolicyExceptionRevokeAPIView,
    PolicyReevaluationAPIView,
    PolicyVersionAPIView,
    PolicyViolationListAPIView,
    PolicyViolationReviewAPIView,
)
from ciclosec.findings.api.views import FindingViewSet
from ciclosec.intelligence.api import ManualSyncView, ProviderDetailsView
from ciclosec.intelligence.private_advisories_api import (
    PrivateAdvisoryCollectionAPIView,
    PrivateAdvisoryDetailAPIView,
    PrivateAdvisoryRevisionAPIView,
)
from ciclosec.inventory.api import (
    ComponentImpactAPIView,
    LicenseCatalogAPIView,
    LicenseGroupsAPIView,
    LicenseInventoryAPIView,
    LicenseInventoryExportAPIView,
    SBOMCompareAPIView,
    SBOMGraphAPIView,
    ServiceInventoryAPIView,
)
from ciclosec.inventory.ci_api import (
    CIImportDownloadView,
    CIImportsView,
    CIImportView,
    CIVEXImportsView,
)
from ciclosec.inventory.vex_api import (
    VEXExportAPIView,
    VEXImportDetailAPIView,
    VEXImportsAPIView,
    VEXIssuerCollectionAPIView,
    VEXIssuerRevokeAPIView,
    VEXStatementReviewAPIView,
)
from ciclosec.notifications.api import (
    NotificationDeliveriesAPIView,
    NotificationRouteAPIView,
    NotificationRoutePreviewAPIView,
    NotificationRoutesAPIView,
    NotificationRouteTestAPIView,
)
from ciclosec.notifications.monitoring_api import OperationalMetricsAPIView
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
from ciclosec.workflows.ci_api import CIWorkflowReportView, CIWorkflowRunsView, CIWorkflowRunView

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
    path(
        "api/ci/projects/<int:project_id>/workflow-runs/",
        CIWorkflowRunsView.as_view(),
        name="api-ci-workflow-runs",
    ),
    path(
        "api/ci/projects/<int:project_id>/workflow-runs/<int:run_id>/",
        CIWorkflowRunView.as_view(),
        name="api-ci-workflow-run",
    ),
    path(
        "api/ci/projects/<int:project_id>/workflow-runs/<int:run_id>/reports/<str:step_id>/",
        CIWorkflowReportView.as_view(),
        name="api-ci-workflow-report",
    ),
    path("admin/", admin_site.urls),
    path("", include("ciclosec.web.urls")),
    path("api/intelligence/sync/", ManualSyncView.as_view(), name="intelligence-sync"),
    path(
        "api/intelligence/private-advisories/",
        PrivateAdvisoryCollectionAPIView.as_view(),
        name="api-private-advisories",
    ),
    path(
        "api/intelligence/private-advisories/<int:advisory_pk>/",
        PrivateAdvisoryDetailAPIView.as_view(),
        name="api-private-advisory",
    ),
    path(
        "api/intelligence/private-advisories/<int:advisory_pk>/revisions/",
        PrivateAdvisoryRevisionAPIView.as_view(),
        name="api-private-advisory-revisions",
    ),
    path(
        "api/projects/<int:project_id>/metric-snapshots/compare/",
        ProjectMetricSnapshotCompareAPIView.as_view(),
        name="api-project-metric-snapshot-compare",
    ),
    path(
        "api/projects/<int:project_id>/metric-badge/",
        ProjectMetricBadgeAPIView.as_view(),
        name="api-project-metric-badge",
    ),
    path(
        "api/projects/<int:project_id>/metric-snapshots/",
        ProjectMetricSnapshotCollectionAPIView.as_view(),
        name="api-project-metric-snapshots",
    ),
    path(
        "api/intelligence/providers/<str:provider>/",
        ProviderDetailsView.as_view(),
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
    path(
        "api/admin/notifications/routes/",
        NotificationRoutesAPIView.as_view(),
        name="api-admin-notification-routes",
    ),
    path(
        "api/admin/notifications/routes/<int:pk>/",
        NotificationRouteAPIView.as_view(),
        name="api-admin-notification-route",
    ),
    path(
        "api/admin/notifications/routes/<int:pk>/preview/",
        NotificationRoutePreviewAPIView.as_view(),
        name="api-admin-notification-route-preview",
    ),
    path(
        "api/admin/notifications/routes/<int:pk>/test/",
        NotificationRouteTestAPIView.as_view(),
        name="api-admin-notification-route-test",
    ),
    path(
        "api/admin/notifications/deliveries/",
        NotificationDeliveriesAPIView.as_view(),
        name="api-admin-notification-deliveries",
    ),
    path(
        "api/admin/operations/metrics/",
        OperationalMetricsAPIView.as_view(),
        name="api-admin-operational-metrics",
    ),
    path("api/admin/ci-identities/", CIIdentitiesView.as_view(), name="api-admin-ci-identities"),
    path(
        "api/admin/ci-identities/<uuid:identity_id>/rotate/",
        CIIdentityRotateView.as_view(),
        name="api-admin-ci-identity-rotate",
    ),
    path(
        "api/admin/ci-identities/<uuid:identity_id>/revoke/",
        CIIdentityRevokeView.as_view(),
        name="api-admin-ci-identity-revoke",
    ),
    path("api/admin/projects/", ProjectsView.as_view(), name="api-admin-projects"),
    path(
        "api/ci/projects/<int:project_id>/sbom-imports/",
        CIImportsView.as_view(),
        name="api-ci-sbom-imports",
    ),
    path(
        "api/ci/projects/<int:project_id>/sbom-imports/<int:pk>/",
        CIImportView.as_view(),
        name="api-ci-sbom-import",
    ),
    path(
        "api/ci/projects/<int:project_id>/sbom-imports/<int:pk>/original/",
        CIImportDownloadView.as_view(),
        name="api-ci-sbom-original",
    ),
    path(
        "api/ci/projects/<int:project_id>/vex-imports/",
        CIVEXImportsView.as_view(),
        name="api-ci-vex-imports",
    ),
    path(
        "api/inventory/vex/issuers/", VEXIssuerCollectionAPIView.as_view(), name="api-vex-issuers"
    ),
    path(
        "api/inventory/vex/issuers/<int:pk>/revoke/",
        VEXIssuerRevokeAPIView.as_view(),
        name="api-vex-issuer-revoke",
    ),
    path("api/inventory/vex/imports/", VEXImportsAPIView.as_view(), name="api-vex-imports"),
    path(
        "api/inventory/vex/imports/<int:pk>/",
        VEXImportDetailAPIView.as_view(),
        name="api-vex-import-detail",
    ),
    path(
        "api/inventory/vex/statements/<int:pk>/review/",
        VEXStatementReviewAPIView.as_view(),
        name="api-vex-statement-review",
    ),
    path("api/inventory/vex/export/", VEXExportAPIView.as_view(), name="api-vex-export"),
    path("api/admin/projects/<int:pk>/", ProjectView.as_view(), name="api-admin-project"),
    path(
        "api/admin/projects/<int:pk>/versions/",
        ProjectVersionsView.as_view(),
        name="api-admin-project-versions",
    ),
    path(
        "api/admin/projects/<int:pk>/versions/<int:version_id>/",
        ProjectVersionView.as_view(),
        name="api-admin-project-version",
    ),
    path("api/admin/project-tags/", ProjectTagsView.as_view(), name="api-admin-project-tags"),
    path(
        "api/admin/project-tags/<int:pk>/", ProjectTagView.as_view(), name="api-admin-project-tag"
    ),
    path(
        "api/admin/projects/<int:pk>/tags/",
        ProjectTagAssignmentsView.as_view(),
        name="api-admin-project-tag-assignments",
    ),
    path(
        "api/admin/projects/<int:pk>/tags/<int:tag_id>/",
        ProjectTagAssignmentView.as_view(),
        name="api-admin-project-tag-assignment",
    ),
    path(
        "api/admin/projects/<int:pk>/groups/",
        ProjectGroupGrantsView.as_view(),
        name="api-admin-project-groups",
    ),
    path(
        "api/admin/projects/<int:pk>/groups/<int:group_id>/",
        ProjectGroupGrantView.as_view(),
        name="api-admin-project-group",
    ),
    path(
        "api/admin/assets/<int:pk>/project/", AssetProjectView.as_view(), name="api-asset-project"
    ),
    path("api/admin/scans/<int:pk>/version/", ScanVersionView.as_view(), name="api-scan-version"),
    path("api/policies/", PolicyCollectionAPIView.as_view(), name="api-policies"),
    path(
        "api/policies/<int:policy_id>/versions/",
        PolicyVersionAPIView.as_view(),
        name="api-policy-versions",
    ),
    path(
        "api/policies/<int:policy_id>/enable/",
        PolicyEnableAPIView.as_view(),
        name="api-policy-enable",
    ),
    path(
        "api/policies/<int:policy_id>/reevaluate/",
        PolicyReevaluationAPIView.as_view(),
        name="api-policy-reevaluate",
    ),
    path(
        "api/policy-evaluations/",
        PolicyEvaluationAPIView.as_view(),
        name="api-policy-evaluate",
    ),
    path(
        "api/policy-evaluations/results/",
        PolicyEvaluationListAPIView.as_view(),
        name="api-policy-evaluation-results",
    ),
    path(
        "api/policy-violations/",
        PolicyViolationListAPIView.as_view(),
        name="api-policy-violations",
    ),
    path(
        "api/policy-violations/<int:violation_id>/review/",
        PolicyViolationReviewAPIView.as_view(),
        name="api-policy-violation-review",
    ),
    path(
        "api/policy-exceptions/",
        PolicyExceptionAPIView.as_view(),
        name="api-policy-exceptions",
    ),
    path(
        "api/policy-exceptions/<int:exception_id>/revoke/",
        PolicyExceptionRevokeAPIView.as_view(),
        name="api-policy-exception-revoke",
    ),
    path(
        "api/ci/projects/<int:project_id>/policy-evaluations/",
        CIPolicyEvaluationAPIView.as_view(),
        name="api-ci-policy-evaluate",
    ),
    path("api/reports/", ReportAPIView.as_view(), name="api-reports"),
    path("api/report-history/", ReportHistoryListAPIView.as_view(), name="api-report-history"),
    path("api/inventory/impact/", ComponentImpactAPIView.as_view(), name="api-inventory-impact"),
    path(
        "api/inventory/licenses/",
        LicenseInventoryAPIView.as_view(),
        name="api-inventory-licenses",
    ),
    path(
        "api/inventory/services/",
        ServiceInventoryAPIView.as_view(),
        name="api-inventory-services",
    ),
    path(
        "api/inventory/licenses/catalog/",
        LicenseCatalogAPIView.as_view(),
        name="api-inventory-license-catalog",
    ),
    path(
        "api/inventory/licenses/groups/",
        LicenseGroupsAPIView.as_view(),
        name="api-inventory-license-groups",
    ),
    path(
        "api/inventory/licenses/export/",
        LicenseInventoryExportAPIView.as_view(),
        name="api-inventory-licenses-export",
    ),
    path("api/inventory/graph/", SBOMGraphAPIView.as_view(), name="api-inventory-graph"),
    path("api/inventory/compare/", SBOMCompareAPIView.as_view(), name="api-inventory-compare"),
    path(
        "api/report-history/<int:pk>/",
        ReportHistoryDetailAPIView.as_view(),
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
