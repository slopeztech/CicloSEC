# MCP server

CicloSec provides a local Model Context Protocol server using the
official [MCP Python SDK](https://py.sdk.modelcontextprotocol.io/). The server
uses the `stdio` transport; it does not open a network listener or change the
Django routes in `project/urls.py`.

## Run

Complete the [local implementation setup](IMPLEMENTATION.md), set
`mcp.enabled: true` in `config/ciclosec.yaml`, then run:

```powershell
uv run ciclosec-mcp
```

Configure an MCP host to launch that command with the CicloSec repository as
its working directory and the required environment variables. The server reads
the same local configuration and environment variables as Django. `stdout` is
reserved for MCP protocol messages; diagnostics are sent to `stderr`.

The read-only tools do not authenticate a separate Django user for each call
or enforce per-asset access. Anyone controlling the MCP host and its stdio
connection can read their results. Asset names, component identities, paths,
finding descriptions and human decision reasons can be sensitive; host or
client processing may transmit them elsewhere. Only connect trusted hosts and
review the data-sharing policy before exposing real results.

The general read-only tools below rely on this host boundary, not on a
Django role. The manual synchronization status tool additionally requires
the enabled synchronization feature and an authenticated active staff
account. The write tools require their respective opt-in, confirmation and an
authenticated active staff account, including when that account is a
superuser. These rules differ from the UI/API role matrix in [API](API.md).
Report generation also requires an explicit opt-in and active staff credentials;
it records an audit event and does not require confirmation.

## Read-only tools

- `list_assets`: paginated asset identities and operational context; no
  repository credential settings are returned. Filter by kind, enabled state
  or name; `get_asset` reads one asset by ID.
- `get_asset_source`: read the source associated with an asset, including its
  source-record ID for management; credential variable names and web
  challenges are omitted.
- `get_web_target`: the registered domain or web service scope and current
  verification status. This read-only tool does not return challenges.
- `get_web_checks`: validated web posture checks for a registered web scan;
  arbitrary execution metadata and raw DNS/HTTP responses are not returned.
- `get_asset_coverage`: recent scan-state counts scoped to enabled assets
  registered in CicloSec, with the configured scan freshness windows.
  `source_changed` counts completed scans whose recorded source differs from
  the current configuration or whose source is missing; `source_unknown`
  counts completed scans without enough recorded identity to verify it.
  Neither counts as current. A matching branch or tag does not prove that its
  underlying content is unchanged.
- `list_scan_history`: paginated status/timing summaries and fixed, sanitized
  diagnostic messages, without raw scan errors, warnings, output, or execution
  metadata. Filter by asset or status; `get_scan` reads one scan by ID.
  Delivery uncertainty and a pending cooperative cancellation are explicitly
  reported; neither field establishes whether a worker is alive.
  Older or unrecognized diagnostics use a generic message.
- `get_scan_coverage`: known scanner source states, finding counts, durations,
  numeric versions and recognized diagnostics, without arbitrary metadata.
- `list_sbom_components`: normalized component identities from the latest SBOM
  or a selected scan; includes the SBOM checksum but not its raw document,
  package URL qualifiers, or file paths. `source_status` is `matched`,
  `changed`, or `unknown` relative to the current source, or `null` when
  there is no SBOM. Matching a branch or tag does not verify its content.
- `list_sbom_services`: normalized CycloneDX service/provider metadata and
  classified data flows from an authorized asset SBOM. Endpoint and provider
  URLs are redacted by default; `include_endpoints=true` requires the existing
  `can_export_sbom` project permission. The tool never contacts declared hosts.
- `list_sbom_licenses`: paginated license expressions, status, source location,
  provenance, catalog snapshot and configured license groups. The optional
  status filter preserves `unknown`, `NOASSERTION` and `NONE` as distinct
  states; this is syntax evidence, not a legal conclusion.
- `get_license_catalog` and `list_license_groups`: return the active local
  SPDX catalog metadata/attribution and editable group definitions.
- `search_component_impact`: paginated cross-project search of SBOM occurrences
  and their vulnerability findings by PURL, name, version or vulnerability ID.
  At least one filter is required; results and totals are scoped to projects
  visible to the authenticated actor, without exposing occurrence file paths.
- `get_sbom_dependency_graph`: bounded graph traversal by SBOM document ID;
  reports depth/node truncation, unknown occurrences and detected cycles.
- `compare_sbom_inventories`: deterministic, paginated comparison of two
  authorized SBOM documents, including dependency-edge changes; ambiguous
  component identities and relationships are reported explicitly.
- `list_findings`: redacted findings, correlation evidence, and risk
  explanations, filterable by asset, scan, affected status, source or text;
  results can be sorted by risk or recency.
  `get_finding` reads one finding by ID. Correlation evidence marks
  `scope_incomplete` when part of an
  advisory's package scope could not be interpreted. `asset_source_status` compares the recorded scan source to
  the current configuration (`matched`, `changed`, or `unknown`). Results
  include history, and a matching source does not prove a finding is current.
  A scanner-reported package version is not proof of the installed version.
  Optional Ruff results use source `ruff` and kind `code_quality`; they are
  not confirmed vulnerabilities. Their relative paths can be sensitive.
  Optional Semgrep results use source `semgrep` and kind `code_security`;
  a match requires review and does not by itself establish exploitability.
  Optional Gitleaks results use source `gitleaks` and kind `secret`; generic
  matches may be false positives or overlap Trivy and never include the value.
  Optional Hadolint results use source `hadolint` and kind `code_quality`.
  Optional Checkov results use source `checkov` and kind `code_security`;
  scan metadata describes its local-only scope and partial coverage.
- `get_intelligence_freshness`: provider freshness states, timestamps and
  bounded coverage metadata (`coverage_basis` is `time_window`, `snapshot`,
  `local_aliases` or `unknown`, with start/end and completeness), without
  provider error text or credentials. EPSS explicitly reports local alias
  coverage as globally unverified.
- `get_intelligence_provider`: bounded synchronization history, record counts,
  coverage and review status without raw errors or arbitrary provider cursors.
- `list_private_advisories`: private advisory revisions visible to the
  authenticated project identity; read-only grants see published revisions,
  while project operators can also see drafts and withdrawn records. It is
  read-only and does not expose provider records. Each revision includes
  `affected_scope_complete`; `false` means the listed exact versions may be
  partial or unknown, and an empty version list does not assert non-affected
  status.

Paginated tools accept a maximum of 100 records per call. These tools are
annotated as read-only and use structured input/output schemas. There is no
shell access or arbitrary filesystem access.

## Capability mapping

| Product capability | API | MCP |
| --- | --- | --- |
| Dashboard and queue | `/api/dashboard/`, `/api/scans/queue-status/` | `get_dashboard`, `get_scan_queue` |
| Assets and sources | `/api/assets/`, `/api/repositories/`, `/api/container-images/`, `/api/web-targets/`, `/api/ip-targets/` | `list_assets`, `get_asset`, `get_asset_source`, `manage_asset` |
| Web ownership and IP authorization | Web target challenge, verify, history and export; IP target authorization and history | `get_web_target`, `manage_web_ownership`, `list_web_verification_history`, `get_ip_target`, `manage_ip_authorization`, `list_ip_authorization_history`, `get_ip_authorization_event` |
| OpenAPI document | Web target `openapi` action | `get_openapi_metadata`, `manage_openapi_document` |
| Scans, scheduling, cancellation and details | `/api/scans/` and asset `scan-schedule` action | `run_scan`, `list_scan_history`, `get_scan`, `get_scan_coverage`, `get_scan_schedule`, `change_scan_schedule`, `cancel_scan`, `get_web_checks`, `list_ip_ports` |
| Findings and human review | `/api/findings/` and `decision` action | `list_findings`, `get_finding`, `review_finding` |
| Versioned policy gates | `/api/policies/`, `/api/policy-evaluations/`, CI policy evaluation | `list_security_policies`, `create_security_policy`, `create_security_policy_version`, `set_security_policy_enabled`, `create_security_policy_exception`, `revoke_security_policy_exception`, `reevaluate_security_policy`, `simulate_policy_evaluation`, `list_policy_evaluations` |
| Normalized SBOM | Asset `sbom` action | `list_sbom_components` |
| CycloneDX services | `/api/inventory/services/` | `list_sbom_services` |
| SBOM license inventory/catalog/groups | `/api/inventory/licenses/` and catalog/groups routes | `list_sbom_licenses`, `get_license_catalog`, `list_license_groups` |
| Component impact search | `/api/inventory/impact/` | `search_component_impact` |
| SBOM dependency graph | `/api/inventory/graph/` | `get_sbom_dependency_graph` |
| SBOM inventory comparison | `/api/inventory/compare/` | `compare_sbom_inventories` |
| SBOM imports and originals | CI `/api/ci/projects/{id}/sbom-imports/`; administrator web UI | `import_sbom`, `list_sbom_imports`, `get_sbom_import`, `cancel_sbom_import`, `export_sbom_import` |
| CycloneDX VEX/VDR evidence | `/api/inventory/vex/`; CI `/api/ci/projects/{id}/vex-imports/`; UI `/vex/` | `import_vex`, `list_vex_imports`, `review_vex_statement`, `export_vex` |
| Reports and history | `/api/reports/`, `/api/report-history/` | `generate_report`, `list_report_history`, `delete_report_history` |
| Intelligence | Dashboard summary, `/api/intelligence/providers/{provider}/`, `/api/intelligence/private-advisories/` and `/api/intelligence/sync/` | `get_intelligence_freshness`, `get_intelligence_provider`, `list_private_advisories`, `get_manual_intelligence_sync_status`, `request_intelligence_sync` |
| Configuration | `/api/configuration/` | `get_configuration`, `change_configuration` |
| Accounts, groups, permissions and audit | `/api/admin/` routes | `list_accounts`, `get_account`, `create_account`, `update_account`, `change_account_password`, `list_groups`, `get_group`, `save_group`, `delete_group`, `list_permissions`, `list_audit` |

This maps product operations, not identical payloads or authentication models.
MCP deliberately withholds raw scanner metadata, OpenAPI documents,
credential variable names and ordinary web challenges. Original SBOM documents
are available only through the separately enabled export tool described below. Source
management, report generation and administrative operations retain their
individual opt-ins, role requirements and confirmation rules below.

## Optional SBOM import and export

These administrative tools require `mcp.enabled`, an active staff superuser
configured through `CICLOSEC_MCP_ADMIN_USERNAME` and
`CICLOSEC_MCP_ADMIN_PASSWORD`, and the corresponding opt-in. Authorization
and configuration are rechecked under lock.

- `mcp.allow_sbom_import` enables `import_sbom`, `list_sbom_imports`,
  `get_sbom_import` and `cancel_sbom_import`. The import and cancellation
  require confirmation. Import reads only the file named by
  `CICLOSEC_MCP_SBOM_PATH` in the trusted host environment, with a 10 MiB
  limit; file paths and document contents are not accepted as tool arguments.
  Supply a stable idempotency key when retrying. Accepted jobs need the Celery
  worker and scheduler to process them.
- `mcp.allow_sbom_export` independently enables `export_sbom_import`.
  Confirmation is required; the complete original and checksum are returned
  to the MCP host and the download is audited. The original can contain
  sensitive data and may be exposed to the host or model. Enable this only
  for trusted clients. The same opt-in enables `export_sbom_licenses`, which
  returns a bounded CSV after confirmation and project `can_export_sbom`
  authorization. It contains license evidence, not license texts or legal
  conclusions.

Both options default to false. These administrator-only tools do not replace project grants for the general
MCP tools. When project isolation is enabled, configure
`CICLOSEC_MCP_READ_USERNAME` and `CICLOSEC_MCP_READ_PASSWORD` for the
project-scoped reader identity; the administrator identity remains separate.

## Optional VEX/VDR import and export

These administrative tools require `mcp.enabled`, an active staff superuser
configured through `CICLOSEC_MCP_ADMIN_USERNAME` and
`CICLOSEC_MCP_ADMIN_PASSWORD`, and separate options for import and export.
Authorization and configuration are rechecked under lock.

- `mcp.allow_vex_import` enables `import_vex`, `list_vex_imports`, and
  `review_vex_statement`. Import and review require confirmation. Import reads
  only `CICLOSEC_MCP_VEX_PATH` from the trusted host environment, bounded by
  `vex.max_document_bytes`; paths and document contents are not tool arguments.
  The CycloneDX JSON version must be enabled in `vex.allowed_spec_versions`,
  pass the installed schema, and carry a valid JSF signature whose key ID and
  public key match an active issuer allowlist entry for that exact project.
  Imports remain evidence separate from local finding decisions, and conflicts
  are surfaced rather than resolved automatically.
- `mcp.allow_vex_export` independently enables `export_vex`. It requires
  `confirm: true`, a project `can_export_vex` grant, an explicit list of
  statement IDs, and statements already accepted as evidence with no conflict.
  Exports are generated from bounded vulnerability, PURL, and analysis fields,
  audited by checksum and selection, and returned as unsigned CycloneDX JSON.
  They do not reuse the provider signature or include private keys or raw
  provider documents.

Both options default to false. CycloneDX JSON 1.4–1.7 are configurable; XML,
OpenVEX, and CSAF are not accepted by this JSF-required integration.

## Optional account and audit administration

Enable `mcp.allow_account_management` and authenticate an active staff
superuser using `CICLOSEC_MCP_ADMIN_USERNAME` and `CICLOSEC_MCP_ADMIN_PASSWORD`.
`list_accounts`, `list_groups`, `list_permissions` and `list_audit` are paginated.
`get_account` and `get_group` read individual records with the same authorization.
Audit action messages and previous configuration values are deliberately omitted.
`create_account`, `update_account`, `change_account_password`, `save_group` and
`delete_group` require confirmation. Account deletion is not supported, as in
the Django admin. The last active superuser with a usable password is protected.

For account creation or password changes, the trusted host supplies
`CICLOSEC_MCP_ACCOUNT_PASSWORD` to the server process. The password is never
accepted in a tool argument or returned in a response. Restart the MCP process
with a new value when changing this host environment variable; do not reuse the
operator credential. Set `usable_password: false` to disable a password when
allowed. Configuration and role authorization are rechecked under lock.

## Optional project portfolio administration

Enable `mcp.allow_portfolio_management` and authenticate an active staff
superuser using `CICLOSEC_MCP_ADMIN_USERNAME` and
`CICLOSEC_MCP_ADMIN_PASSWORD`. `list_projects` returns paginated project
summaries; `get_project` includes versions, tags, and direct group grants.
`manage_portfolio` creates or changes projects, versions, tags, grants, asset
assignments, and scan-version classifications. Every mutation requires
`confirm: true`; changes are audited with the MCP channel. Project hierarchy,
history, and cross-project version constraints are enforced by the same
services as the API and UI.

This option is independent of `mcp.allow_account_management`. Enabling it does
not grant project access to the MCP administrator or any other identity; use
the configured read identity and project-group grants for ordinary reads and
operations.

## Project metric trends (F12, partial)

`list_project_metric_snapshots` returns paginated immutable observations for an
authorized project, optionally filtered by `project_version_id`.
`compare_project_metric_snapshots` returns numeric deltas between two
chronological snapshots (ID breaks timestamp ties) in the same project/version
and calculation scope.
Both tools require the configured project reader when project isolation is
enabled. They expose only aggregate component, vulnerability, risk, policy,
and coverage metrics; they do not reconstruct unobserved history. Snapshot
capture is available through the authenticated UI and REST API, not MCP.
`generate_report` can include the latest project snapshot and its compatible
delta with `include_project_metrics: true`; this is disabled by default and
rechecks the configured report operator's project access. The SVG metric badge
is a REST-only authenticated endpoint. Operational metrics and alerting are
available through the admin REST API and configured global notification routes.
OIDC-first/LDAP-conditional evaluation is documented; no external authentication
backend is installed or enabled without provider-specific approval.

## Optional asset, authorization and scheduling tools

- `mcp.allow_asset_management` enables confirmed `manage_asset` create/update/
  delete operations for assets and repository, container, web and IP sources.
  Deletion requires a staff superuser. Source IDs are source-record IDs, not
  necessarily asset IDs. Credential variable names and challenge values are
  omitted from these responses.
- `mcp.allow_target_authorization` enables `manage_web_ownership` and
  `manage_ip_authorization`. Web challenge creation returns the value intended
  for publication in DNS or HTTPS; only share it with a trusted host. Verification
  makes bounded network requests. IP authorization requires a staff superuser,
  an explicitly reviewed revision, and a non-sensitive authorization reference.
  `get_ip_target` returns the complete configured port scope for review.
- `list_web_verification_history`, `list_ip_authorization_history` and
  `get_ip_authorization_event` provide recorded history and IP scopes without
  exposing web challenge tokens.
- `mcp.allow_openapi_management` enables `get_openapi_metadata` and confirmed
  `manage_openapi_document`. Uploads read only the path configured in the
  trusted server environment as `CICLOSEC_MCP_OPENAPI_PATH`; the document is
  size-limited, validated, and never returned by MCP. Changes require the
  current web target revision.
- `get_scan_schedule` returns a reviewed source and fingerprint, omitting the
  credential variable name. `mcp.allow_scan_scheduling` enables confirmed
  `change_scan_schedule`. Enabling immediately requests the first scan, and
  uncertain delivery is reported as an error with the scan ID for inspection.
- `mcp.allow_scan_cancellation` enables confirmed `cancel_scan` for queued,
  web or IP scans. A pending cooperative cancellation is not proof that the
  worker has stopped.
- `get_dashboard` and `get_scan_queue` return bounded dashboard data and
  recorded queue capacity; queue counts do not prove worker health.
- `list_report_history` and `delete_report_history` require the report
  generation permission and staff credentials. They observe the same
  owner/superuser scope as the web interface; deletion requires confirmation.

All these options default to false and are rechecked together with the role
inside the transaction that changes the corresponding resource.

## Optional configuration administration

`get_configuration` and `change_configuration` require `mcp.enabled`,
`mcp.allow_configuration`, and credentials for an active staff superuser.
Only editable options are returned; credential settings are excluded.
Changes require a revision and `confirm: true` and use the same locking,
validation and audit as the dashboard. The MCP permission and superuser role
are rechecked under lock. This option is disabled by default.

`list_sbom_components` and `list_sbom_services` are not full SBOM exports.
Service endpoints and provider URLs are omitted unless explicitly requested by
an actor with `can_export_sbom`; reading service metadata otherwise needs only
the same project visibility as other SBOM inventory. Cross-format SBOM
conversion is rejected internally when it could lose source metadata, scope,
or relationships; no MCP tool exposes raw SBOM documents.

## Protocol verification

Run the focused protocol checks with:

```powershell
uv run --no-sync pytest tests/integration/test_mcp_protocol.py -q
```

The tests use the official MCP Python SDK client. They verify initialization
and tool discovery against a child server over `stdio`, then call the
read-only tools through the SDK protocol transport with deterministic service
fixtures. They also exercise the scan request and history through stdio with
simulated dispatch, check pagination and input bounds, and verify default
write restrictions. These checks do not contact external providers or exercise
live repository data; service redaction and API behavior are covered separately.

## Optional report generation

Set `mcp.allow_report_generation: true` and provide
`CICLOSEC_MCP_ADMIN_USERNAME` and `CICLOSEC_MCP_ADMIN_PASSWORD` for an active
staff user. Both `mcp.enabled` and this permission are rechecked with the
staff flag under database locks before the audit event is committed and the
response is returned. A revocation committed before the lock prevents the
response; a later revocation cannot recall a response. These concurrency
guarantees require PostgreSQL, and the password is authenticated before the
lock. A failed audit prevents the report from being returned.

For example call `generate_report` with
`{"scan_id": 123, "format": "json"}` or
`{"asset_id": 42, "format": "xlsx", "start": "2026-01-01T00:00:00Z"}`.
Optional `include_project_metrics: true` adds the authorized project's latest
snapshot and same-calculation-version delta; it is off by default and is
recorded in report history and audit metadata.
The same scope, formats, filters, redaction and limits as [API](API.md#informes-de-escaneos)
apply. The structured response contains the versioned report DTO; its content
also contains one embedded MCP resource with the requested format. Text formats
use a text resource; PDF and XLSX use a base64 blob. The rendered file and the
structured JSON are each limited to 1 000 000 bytes before transport encoding;
the protocol response can be larger due to base64 and the additional DTO. No
host path or persistent resource is created. The tool has no advertised MCP
output schema because it returns a structured DTO alongside an embedded resource.

To include scanner-recorded vulnerability package names and versions in the
embedded HTML, PDF, Markdown or XLSX, explicitly pass `"include_packages": true`.
These details can be sensitive and are shared with the MCP host; package
details remain absent from the structured DTO. The option is rejected for JSON,
CSV and SARIF. TCP service observations are included by default in both the
structured DTO and the embedded report and may reveal sensitive service
information; web check results are also included. The DTO is now version 1.4;
see the API documentation for the schema additions and limits. Other
scanner text, paths and raw evidence remain excluded. Passing
`"include_evidence": true` includes only normalized correlation indicators
in the structured DTO and embedded report, never secret-finding evidence.
Passing `"include_licenses": true` explicitly adds normalized license
declarations, source locations and catalog attribution to the structured DTO
and report; this evidence is sensitive and does not constitute legal advice.
Advisory links are generated
offline; following them contacts the external advisory site.

Each successful request stores only actor, time, IDs, filter scope, format and
whether package details and normalized evidence were requested in
the read-only **Report audit entries** section of Django admin; it does not
store report contents. The audit is database-backed, not tamper-proof, and does
not cover other channels or direct database access. A trusted MCP host can access
the returned content; CicloSec does not transmit reports to third parties.
The dashboard also stores a separate, manually deletable metadata history for
successful reports from all channels; deleting its entry does not delete the MCP
audit. If history storage fails, the MCP audit and history both roll back and
the report is not released.

## Optional scan requests

The `run_scan` tool is disabled by default. Enable `mcp.enabled`,
`mcp.allow_run_scan` and `scanning.execution.allow_on_demand`, and set
`CICLOSEC_MCP_ADMIN_USERNAME` and `CICLOSEC_MCP_ADMIN_PASSWORD` in the MCP
server environment to an active Django staff account. A superuser must also
be staff for MCP. Do not commit credentials or expose them to untrusted hosts.
The host can call the tool for any eligible registered asset; there is no
per-asset authorization boundary.

Call `run_scan` with `{"asset_id": 123, "confirm": true}`. The ID must be
a positive integer and the confirmation a boolean. The source must already be
registered, enabled and authorized using the same rules as UI/API. Web targets
require current proof and are rechecked before network operations. Repository
scanners require the separate network authorization; local images require the
Docker settings and an exact allowlist match. The tool does not accept a URL,
path, command or image as an execution target, and does not run scanners in
the MCP process. Extra arguments are ignored by the MCP SDK; they do not
change the registered asset selected by `asset_id`. A worker executes any
accepted job separately.

The structured response has `asset_id`, `scan_id`, `status`, and `outcome`:

- `accepted`: the broker publication call returned; it does not prove execution.
- `dispatch_pending`: publication awaits an enclosing transaction's commit.
- `delivery_uncertain`: publication failed ambiguously; inspect the scan and
  worker before acting, and do not retry automatically.
- `duplicate`: an existing active scan is returned with its ID and current status.
- `queue_full`: no scan was created; `scan_id` and `status` are null.

Use `list_scan_history` with the asset ID to inspect subsequent recorded status.
Neither tool returns raw scanner output, credentials or scan metadata. The
reservation and its MCP audit event commit together before publication. The
transaction locks and rechecks `mcp.enabled`, `mcp.allow_run_scan`, on-demand
scanning and the account's active/staff flags before admitting the scan. A
revocation committed before the relevant lock prevents reservation; a later
revocation does not cancel accepted work. Authentication precedes the lock and
the password is not checked again under it. The configuration and locking
guarantees require PostgreSQL; SQLite does not provide equivalent concurrency.

## Optional intelligence synchronization

The write tool `request_intelligence_sync` is disabled by default. To enable
it, set `mcp.allow_intelligence_sync: true` and provide
`CICLOSEC_MCP_ADMIN_USERNAME` and `CICLOSEC_MCP_ADMIN_PASSWORD` in the MCP
server process environment. The account must be active and have Django staff
privileges. Do not commit credentials or expose them to untrusted processes.
The MCP host has access to every capability enabled on its server process.

Call the tool with `{"confirm": true}` to explicitly request contact with the
external providers. Optionally pass `provider` (`nvd`, `osv`,
`github_advisories`, `cisa_kev`, `epss`, `debian_osv`, `ubuntu_osv`, `redhat_osv`
or `alpine_osv`) to request only that provider; omitting
it preserves the existing all-provider behavior. It returns an individual state
for each requested provider, not a guarantee that synchronization finished or
that historical coverage is complete. `get_manual_intelligence_sync_status` reports the latest manual
request per provider and requires the same enabled setting and authentication.
An uncertain delivery must be investigated before retrying; it does not prove
that the broker rejected the task. This write tool is marked as having external
effects; `review_finding` also writes, but does not contact providers.
Synchronizing CicloSec intelligence does not update the Trivy or OSV-Scanner
executables or their separate scanner databases.
The four distribution providers are OSV ecosystem mirrors, not direct vendor
downloads. Their initial window covers 30 days of changes, and coverage remains
unverified because withdrawn records can leave ecosystem indices. They do not
send local package inventories and cannot confirm distribution applicability.
`list_private_advisories` requires project isolation and the configured
`CICLOSEC_MCP_READ_USERNAME` / `CICLOSEC_MCP_READ_PASSWORD` reader identity;
without an authenticated project context, the tool denies access to private data.
Their periodic schedules are disabled by default; see
[the provider evaluation](SECURITY_SCAN_EXPANSION_PLAN.md#fase-5--proveedores-de-inteligencia-adicionales)
for provenance, licensing and limitations.
The reservation transaction locks and rechecks the synchronization setting
and then the account's active and staff flags, including for superusers.
Disabling the setting or revoking the account before the corresponding lock prevents
publication; revocation after the reservations commit does not cancel those
tasks. Status reads recheck those flags but do not lock them for the entire
read. Authentication happens before these checks; the password is not checked
again under the lock. Authorized requests are
audited per provider with the actor and MCP channel before publication;
reservation outcomes do not prove delivery or completion. Failed authorization
and requests made before the audit migration are not attributed retroactively.

## Human finding decisions

The write tool `review_finding` is disabled by default. Enable
`mcp.allow_finding_decisions: true` and provide
`CICLOSEC_MCP_ADMIN_USERNAME` and `CICLOSEC_MCP_ADMIN_PASSWORD` with the staff
credentials used by the MCP server. The tool requires `confirm: true`, a
finding ID, a status (`open`, `assigned`, `accepted_risk`, `false_positive`,
or `closed`), and a reason. It may accept an active user's `assignee_id`.

The decision is recorded as an audit event and remains separate from
the technical affected status and risk assessment. The REST API exposes the
same operation through `POST /api/findings/{id}/decision/` for active operators
and superusers. Decisions support typed justifications, comments, and optional
expiration. A portable decision is inherited only for the same canonical CVE
and exact component PURL, including component version, within the same project;
it never crosses project boundaries or matches by package name. Expired and
revoked decisions do not reveal older approvals.

The `list_policy_violations` and `review_policy_violation` tools expose
policy-rule evidence and audited human dispositions for authorized assets.
Listing may be scoped to one `asset_id` or cover all visible assets, with
outcome, rule state, human review status, and bounded pagination filters.
Review requires the same opt-in, staff credentials, and explicit confirmation;
it does not alter the technical policy outcome. The REST equivalents are
`GET /api/policy-violations/` and
`POST /api/policy-violations/{id}/review/`.

The MCP decision transaction locks and rechecks the decision
setting, then the active and staff flags, including for superusers: a
revocation committed before the corresponding lock prevents the decision;
a later revocation does not undo a committed
decision. Authentication occurs before the lock, not again during it.
Neither interface reruns scanners or overwrites scanner findings. Direct
database access is outside these guarantees.

## Policy management and evaluation

Policy tools require `mcp.allow_portfolio_management: true` and the active
staff credentials described above. `list_security_policies` reads definitions
and versions; create/version, enable/disable, exception creation/revocation
and bounded reevaluation are write operations that require `confirm: true`.
Exceptions identify one immutable policy version and rule, require a reason
and expiration, and are auditable. `simulate_policy_evaluation` evaluates the
current versions for an authorized asset scan, while `list_policy_evaluations`
returns its visible results. These operations do not execute arbitrary
expressions; unknown inputs remain `unknown`, not an implicit pass.

The REST CI endpoint is separate from MCP and requires a CI identity with the
dedicated policy-evaluation permission. It requires an explicit `fail_on` list
and distinguishes a compliance failure from a technical HTTP failure.
# Inventario IP

`get_ip_target` consulta el estado y límites de una IP registrada;
`list_ip_ports` devuelve observaciones TCP paginadas. Un puerto abierto no es
un hallazgo. La gestión y autorización requieren las opciones MCP indicadas
arriba; el escaneo bajo demanda conserva las comprobaciones de autorización,
frecuencia y alcance de la API.
