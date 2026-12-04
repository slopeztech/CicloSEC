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

The six general read-only tools below rely on this host boundary, not on a
Django role. The manual synchronization status tool additionally requires
the enabled synchronization feature and an authenticated active staff
account. The write tools require their respective opt-in, confirmation and an
authenticated active staff account, including when that account is a
superuser. These rules differ from the UI/API role matrix in [API](API.md).
Report generation also requires an explicit opt-in and active staff credentials;
it records an audit event and does not require confirmation.

## Read-only tools

- `list_assets`: paginated asset identities and operational context; no
  repository credential settings are returned.
- `get_asset_coverage`: recent scan-state counts scoped to enabled assets
  registered in CicloSec, with the configured scan freshness windows.
  `source_changed` counts completed scans whose recorded source differs from
  the current configuration or whose source is missing; `source_unknown`
  counts completed scans without enough recorded identity to verify it.
  Neither counts as current. A matching branch or tag does not prove that its
  underlying content is unchanged.
- `list_scan_history`: paginated status/timing summaries and fixed, sanitized
  diagnostic messages, without raw scan errors, warnings, output, or execution
  metadata. Older or unrecognized diagnostics use a generic message.
- `list_sbom_components`: normalized component identities from the latest SBOM
  or a selected scan; includes the SBOM checksum but not its raw document,
  package URL qualifiers, or file paths. `source_status` is `matched`,
  `changed`, or `unknown` relative to the current source, or `null` when
  there is no SBOM. Matching a branch or tag does not verify its content.
- `list_findings`: redacted findings, correlation evidence, and risk
  explanations. Correlation evidence marks `scope_incomplete` when part of an
  advisory's package scope could not be interpreted. `asset_source_status` compares the recorded scan source to
  the current configuration (`matched`, `changed`, or `unknown`). Results
  include history, and a matching source does not prove a finding is current.
  A scanner-reported package version is not proof of the installed version.
- `get_intelligence_freshness`: provider freshness states, timestamps and
  bounded coverage metadata (`coverage_basis` is `time_window`, `snapshot`,
  `local_aliases` or `unknown`, with start/end and completeness), without
  provider error text or credentials. EPSS explicitly reports local alias
  coverage as globally unverified.

Paginated tools accept a maximum of 100 records per call. These tools are
annotated as read-only and use structured input/output schemas. There is no
shell access, arbitrary filesystem access, or configuration-editing tool.

`list_sbom_components` is not a full SBOM export. Cross-format SBOM conversion
is rejected internally when it could lose source metadata, scope, or
relationships; no MCP tool exposes raw SBOM documents.

## Protocol verification

Run the focused protocol checks with:

```powershell
uv run --no-sync pytest tests/integration/test_mcp_protocol.py -q
```

The tests use the official MCP Python SDK client. They verify initialization
and tool discovery against a child server over `stdio`, then call the six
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
The same scope, formats, filters, redaction and limits as [API](API.md#informes-de-escaneos)
apply. The structured response contains the versioned report DTO; its content
also contains one embedded MCP resource with the requested format. Text formats
use a text resource; PDF and XLSX use a base64 blob. The rendered file and the
structured JSON are each limited to 1 000 000 bytes before transport encoding;
the protocol response can be larger due to base64 and the additional DTO. No
host path or persistent resource is created. The tool has no advertised MCP
output schema because it returns a structured DTO alongside an embedded resource.

Each successful request stores only actor, time, IDs, filter scope and format in
the read-only **Report audit entries** section of Django admin; it does not
store report contents. The audit is database-backed, not tamper-proof, and does
not cover other channels or direct database access. A trusted MCP host can access
the returned content; CicloSec does not transmit reports to third parties.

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
registered, enabled and authorized using the same rules as UI/API. Repository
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
`github_advisories`, `cisa_kev` or `epss`) to request only that provider; omitting
it preserves the existing all-provider behavior. It returns an individual state
for each requested provider, not a guarantee that synchronization finished or
that historical coverage is complete. `get_manual_intelligence_sync_status` reports the latest manual
request per provider and requires the same enabled setting and authentication.
An uncertain delivery must be investigated before retrying; it does not prove
that the broker rejected the task. This write tool is marked as having external
effects; `review_finding` also writes, but does not contact providers.
Synchronizing CicloSec intelligence does not update the Trivy or OSV-Scanner
executables or their separate scanner databases.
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
and superusers. The MCP decision transaction locks and rechecks the decision
setting, then the active and staff flags, including for superusers: a
revocation committed before the corresponding lock prevents the decision;
a later revocation does not undo a committed
decision. Authentication occurs before the lock, not again during it.
Neither interface reruns scanners or overwrites scanner findings. Direct
database access is outside these guarantees.
