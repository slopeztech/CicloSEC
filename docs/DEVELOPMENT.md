# Development

For the full local walkthrough—including registering a repository, configuring
GitHub access, requesting a scan, and checking its results—see the
[implementation guide](IMPLEMENTATION.md). Production is not ready for public
exposure; its concrete blockers and rollout gates are documented there.

## Requirements

- Docker Desktop or Docker Engine with Compose
- PowerShell 5.1+ on Windows, or Bash on Linux/macOS

## Automatic local setup

Native setup installs `uv` if needed, provisions Python 3.12, syncs the locked
Python dependencies, and installs the pinned Trivy and OSV-Scanner release
binaries into the project virtual environment. It creates local configuration
only when it does not already exist, generates local secrets, starts
PostgreSQL/Redis, applies migrations, and runs Django's configuration check.

On Windows:

```powershell
.\scripts\setup.ps1
```

On Linux/macOS:

```bash
bash scripts/setup.sh
```

The scripts require a running Docker daemon for PostgreSQL and Redis. To build
and run the web app and worker in containers instead:

```powershell
.\scripts\setup.ps1 -Docker
```

```bash
bash scripts/setup.sh --docker
```

Docker mode installs Python dependencies and both scanners in the image and
starts the local app stack; only Docker Desktop/Engine with Compose is installed
on the host. The local web server binds to loopback. Neither mode enables
on-demand scans or configures a GitHub token. The image includes
development/test tools and is not suitable for production.
Before startup, the scripts validate the resolved Compose configuration. In
Docker mode, Compose `up --wait` waits for web, worker, PostgreSQL and Redis to
be healthy before setup continues. This requires Docker Compose v2.17 or newer.
The setup then runs `ciclosec_doctor` to verify the login page, database,
migrations, Redis, worker response and scanner binaries; `docker compose
--profile app ps` shows the resulting health status.

## Run locally after native setup

Create a local Django account:

```powershell
uv run python manage.py createsuperuser
```

Start the web app:

```powershell
uv run uvicorn ciclosec.project.asgi:application --host 127.0.0.1 --port 8000 --loop ciclosec.project.event_loop:new_event_loop
```

The dashboard uses authenticated server-sent events backed by PostgreSQL
transaction notifications. Apply migrations before starting; updates committed
by the web process or a worker refresh the visible page without navigation.
The connection is renewed every 60 seconds to recheck the session and reconcile
time-dependent information. Form edits and focused controls defer replacement.
Navigation counters refresh independently even while a form is being edited.
They show global registered assets and historical findings, running scan records
(not queued jobs), and report-history entries visible to the current user;
superusers see all report entries. Dashboard URL filters do not affect them.
Running records can be stale after an interrupted process. A failed counter
refresh is shown in the sidebar and retried on the next event or fallback cycle.
If the stream, PostgreSQL, ASGI or the 32-stream per-process limit is unavailable,
the browser displays a warning and refreshes fragments every 10 seconds instead.
SQLite and `runserver` use this fallback. Generated report files are not updated
after download. Do not expose this development server to untrusted networks.

Run the Celery worker in another terminal. On Windows, use the `solo` pool:

```powershell
uv run celery -A ciclosec.project.celery:app worker --loglevel INFO --pool solo
```

The Windows worker executes one task at a time and may not respond to control
pings while busy. On Linux and macOS, use the default pool:

```bash
uv run celery -A ciclosec.project.celery:app worker --loglevel INFO
```

Run one Beat process per environment; duplicate schedulers can enqueue duplicate
provider work. The native-mode command is:

```powershell
uv run celery -A ciclosec.project.celery:app beat --loglevel INFO
```

For Docker mode, create a local Django account with
`docker compose exec web python manage.py createsuperuser`. The optional Celery
Beat scheduler is not started by default because it contacts external
intelligence providers; start one instance deliberately with
`docker compose --profile scheduler up -d beat`.

The database contains an administrator-settings revision and audit table.
Active superusers can edit a limited set of connected options at `/settings/`;
each change requires CSRF protection and confirmation, checks its revision,
and is audited. Scan admission and worker
execution, scan schedules and coverage, intelligence freshness, console
notifications, and MCP startup and write permissions read validated database
overrides over the YAML configuration. Missing or invalid settings fail rather
than silently reverting to YAML. At startup, the default Beat scheduler reads a
validated database snapshot before opening its schedule file; if that read fails,
Beat does not start. Provider enablement and intervals are fixed until Beat is
restarted. A running Beat can still dispatch its previous schedule after a
change or database outage; stop or restart it manually after checking active
jobs. Changing Beat's scheduler class bypasses this integration. The settings
page exposes provider scheduling and intervals, not a global network or
provider-disable switch. Manual intelligence synchronization still requests all
providers regardless of these settings, and disabling a schedule does not
cancel queued, running, or retrying tasks. Enabling a schedule can lead to
external requests when Beat is running. An absent provider remains disabled
when only its interval is changed.
The settings page shows up to 50 Beat scheduler observations. Each updated Beat
records a random instance ID, its startup override revision, and a timestamp
while ticking, at most once every 20 seconds. An observation older than 90
seconds, a future timestamp, or an unexpected revision is unknown, not proof
that a process is stopped. A recent observation confirms only an earlier tick;
it does not discover uninstrumented instances or verify their YAML base.
Revision comparisons are conservative: any subsequent global setting change
shows the instance as pending, even if it did not alter Beat's schedule. Refresh
the page to recompute statuses. If a heartbeat write fails, that scheduler tick
fails before dispatch; an outage immediately after a heartbeat can still allow
dispatch until the next check. Observations are not automatically deleted.
Web, worker, and external MCP revision reporting and other options remain
unimplemented. Do not rely on this partial integration for settings that are not
listed here.
The page does not manage accounts. It never contains credentials or restarts services.

### Configuration catalogue and precedence

The Pydantic defaults are used for omitted YAML fields; each process loads its
own YAML at startup. Validated database overrides take precedence for the
connected settings below. `/settings/` shows their current effective values
for the web process; it does not prove that another process uses the same
YAML or version. `B` means boolean, `N` positive integer and `D` a positive
duration such as `6h`. Default values below are schema defaults, not a claim
about the current installation. Every UI change is superuser-only, confirmed
and audited; none of these fields contains a credential value.

| Editable key | Type; default | Consumer and application | Security or operational consequence |
|---|---|---|---|
| `scanning.execution.allow_on_demand` | B; false | Web/API/MCP on request | Allows manual scan requests. |
| `scanning.execution.allow_repository_scanners_with_network` | B; false | Admission and worker checks before sensitive operations | Authorizes network-capable repository scanners; does not interrupt an operation already started. |
| `scanning.execution.enable_ruff` | B; false | Worker at scan preparation | Opts in to local Python linting; does not stop an invocation already started. |
| `scanning.execution.enable_semgrep` | B; false | Worker at scan preparation | Opts in to local SAST with bundled rules; does not stop an invocation already started. |
| `scanning.execution.enable_gitleaks` | B; false | Worker at scan preparation | Opts in to the Gitleaks generic-secret rule; matches require review. |
| `scanning.execution.enable_hadolint` | B; false | Worker at scan preparation | Opts in to local Dockerfile linting; no images are built. |
| `scanning.execution.enable_checkov` | B; true | Worker at scan preparation | Enables isolated IaC scanning when Docker is authorized. |
| `scanning.execution.repository_scanner_use_local_databases` | B; false | Worker at scan preparation; local doctor | Uses configured local databases, but does not prohibit all network access. |
| `scanning.execution.timeout_seconds` | N; 900, maximum 86400 | Worker at scan preparation | Limits scanner execution; already running processes retain their selected timeout. |
| `scanning.execution.max_concurrent_scans` | N; 2, maximum 64 | Worker at claim | Limits concurrent scans, without stopping running scans. |
| `scanning.execution.max_queued_scans` | N; 50 | UI/API/MCP and scheduler at reservation | Limits admission, not existing queued scans. |
| `scanning.schedules.repositories` | D; 24h | Scheduler and coverage calculation | Interval applies only to authorized assets. |
| `scanning.schedules.container_images` | D; 24h | Scheduler and coverage calculation | Interval applies only to authorized assets. |
| `docker.enabled` | B; false | UI/API and worker checks | Permits the configured local-image scan path. |
| `docker.allow_local_daemon` | B; false | UI/API and worker checks | Authorizes access to a privileged local daemon; does not stop started operations. |
| `intelligence.stale_after` | D; 24h | Web, API and MCP freshness calculation | Changes classification, not provider execution. |
| `notifications.enabled` | B; true | Worker after scan | Requires configured console channels; notification is best effort. |
| `mcp.enabled` | B; false | MCP startup, scan requests and UI display | Does not stop an already running MCP server; disabling blocks new MCP scan requests. |
| `mcp.allow_run_scan` | B; false | MCP before each scan reservation | Also requires on-demand scanning, active staff credentials and confirmation. |
| `mcp.allow_report_generation` | B; false | MCP before each report release | Requires active staff credentials and records scope/format in the report audit. |
| `mcp.allow_intelligence_sync` | B; false | MCP before each protected request | Also requires active staff credentials and confirmation; accepted jobs continue. |
| `mcp.allow_finding_decisions` | B; false | MCP before each protected request | Also requires active staff credentials and confirmation. |
| `intelligence.providers.<provider>.enabled` | B; absent provider disabled | Beat startup snapshot | Enables scheduling, not a global provider or manual-sync switch. |
| `intelligence.providers.<provider>.refresh_interval` | D; provider-specific | Beat startup snapshot | Requires a manual Beat restart to take effect; does not enable an absent provider. |

`<provider>` is `nvd`, `osv`, `github_advisories`, `cisa_kev` or `epss`.
Default Beat intervals are respectively 6h, 6h, 6h, 1h and 24h when no
interval is configured. Provider and asset intervals are validated against
the representable scheduler range; a provider's next deadline must also be
representable at validation time. Changing a setting does not cancel an
already accepted request. Beat keeps its startup snapshot; other connected
consumers read effective settings at their documented operation boundaries.
A check immediately before an external effect is not atomic with that effect.
The protected MCP write transactions lock and recheck their individual feature
setting before locking the actor. A setting disabled before that lock prevents
the write; a later disable does not undo a committed decision or reservation.

Other recognized configuration is not editable on this page:

| YAML key | Type / default | Consumer and effect |
|---|---|---|
| `application.environment` | local/test/production; local | Django startup, including debug mode; restart processes after changing YAML. |
| `application.timezone` | string; Europe/Madrid | Django/Celery startup; restart processes after changing YAML. A legacy DB override is recognized but does not change Django's startup timezone. |
| `database.url_env` | environment-variable name; `CICLOSEC_DATABASE_URL` | Django startup; its environment value is a secret URL, not a settings form value. |
| `tasks.broker_url_env`, `tasks.result_backend_url_env` | environment-variable names; `CICLOSEC_REDIS_URL` | Celery startup; environment values may contain credentials. |
| `scanning.execution.repository_scanner_osv_db_cache_directory`, `repository_scanner_trivy_cache_directory` | path or null; null | Worker local-database preparation and local doctor; YAML changes require restarting those processes. Paths may be sensitive. |
| `github.token_env`, `github.allowed_credential_envs` | environment-variable name and list; default token name and empty list | UI/API validation and worker credential selection; restart affected processes after a coordinated YAML change. Names are metadata; values remain in the worker environment. |
| `docker.images` | list of image references; empty | Admission and worker allowlist; YAML changes require process restart. References may be sensitive. |
| `notifications.channels` | list; empty | Worker; only the configured `console` type exists. Restart worker after changing YAML. |
| `mcp.transport` | `stdio` | The MCP server uses stdio; no remote transport is provided. |

The schema also accepts `application.name`, `github.enabled`,
`github.repositories`, `infrastructure.enabled`, `infrastructure.servers`,
`scanning.schedules.intelligence_default`,
`scanning.schedules.intelligence_full_reconciliation` and provider `priority`;
these do not currently implement their apparent
operational capability. Some are accepted as legacy database override keys,
but are not offered as functional UI controls. Configure repositories through
the asset interface, not `github.repositories`. Do not infer a feature or a
network restriction from one of these unused keys.

The diagnostic command reports YAML loading separately from effective
configuration validation. Its local scanner-database check uses the effective
setting in the diagnostic process; unavailable or invalid configuration is an
error or unknown, not a fallback to YAML. It cannot verify the settings or
local scanner caches of other processes.

## Scan completion notifications

The configured `console` channel logs a short summary when a claimed scan
reaches a terminal state. The summary contains only the scan ID, final status,
and finding count. Duplicate task deliveries do not emit another completion
notification. Enable it with `notifications.enabled: true` and a
`notifications.channels` entry of `type: console` in `config/ciclosec.yaml`.

This is best-effort application logging, not durable delivery: it has no
separate retry or delivery history and does not provide email or webhooks.
Notification logging does not change the scan result.

The web development server binds to loopback only. PostgreSQL and Redis ports
in Compose are also bound to loopback. The defaults are `5433` and `6380` to
avoid collisions with existing local services; override them in `.env` if
needed.

## Asset API

The authenticated API manages assets and their repository or container-image
configuration at `/api/assets/`, `/api/repositories/`, and
`/api/container-images/`. Create a Django user with
`uv run python manage.py createsuperuser` before using the API. Keep the
development server bound to loopback; the API is not intended for public
exposure.

Repository configuration is stored in the database, not bootstrapped from the
`github.repositories` YAML example. The scanner uses `credential_env` on the
repository record, or the environment variable named by `github.token_env`.
An administrator must add any other permitted GitHub token variable names to
`github.allowed_credential_envs` in the protected YAML configuration. Existing
sources using other names are blocked until corrected or explicitly authorized.
The web process and worker must use the same policy and be restarted in a
coordinated maintenance window; running processes do not reload this setting.
In Docker Compose, `.env` is injected only into the worker so the GitHub token
is not exposed to the web, migration, or Beat containers.

The PostgreSQL named volume persists when containers stop. Changing
`POSTGRES_PASSWORD` after the volume has been initialized does not rotate the
database role password. Preserve the volume when it contains useful data;
change the database role deliberately rather than deleting the volume to
resolve a password mismatch.

## Dashboard and read-only APIs

After applying migrations, create a local Django user with
`uv run python manage.py createsuperuser`, then open `http://127.0.0.1:8000/`
and sign in. Dashboard queries require authentication; scan requests are shown
only when explicitly enabled and use the authenticated scan API. The dashboard
is designed for the loopback-only development server. There is no public
registration or anonymous dashboard access.

Web routes use English paths: `/assets/`, `/findings/`, `/history/`,
`/intelligence/`, and `/integrations/`. The former Spanish paths are no longer
available; update bookmarks and integrations that use them. API routes remain
unchanged.

`GET /api/dashboard/` returns bounded coverage, asset, scan-history, finding,
and intelligence-source summaries. It accepts optional `asset_id` and
`affected_status` filters plus `assets_page`, `scans_page`, and
`findings_page` page numbers. The dashboard shows at most 20 assets and the 10
most recent scans and findings per page; navigation preserves active filters.
Each API page includes its total.
Dashboard totals, severity counts, urgent findings, navigation counts, and the
unfiltered findings page show the latest observation for each asset, source,
kind, and fingerprint. Distinct sources remain separate. Earlier observations
remain in scan history and in the findings page when filtering by scan ID.
Findings missing from a later scan remain visible; absence, especially in a
partial scan, does not establish remediation. The findings API and MCP continue
to expose individual historical observations.
`GET /api/assets/{id}/sbom/` returns normalized, paginated components from the
latest SBOM; use `scan_run_id` to select an earlier scan. The default page size
is 100 and the maximum is 100. SBOM responses omit raw package URLs and source
paths. These endpoints require authentication and do not return raw scan or
provider error text. When `scanning.execution.allow_on_demand` is enabled, the
dashboard offers a CSRF-protected scan request for enabled assets; repository
and local-image safety checks remain enforced by the scan API.

The home page shows up to five high- or critical-risk findings without a
closed, accepted-risk, or false-positive decision. These are historical
findings, not a guarantee of current exposure; URL filters still apply even
though the filter form is no longer shown. The running-activity panel shows
counts and up to five recorded running scans and provider syncs, not queued
jobs. Persisted running states can be stale after an interrupted process.
Recent CVEs are taken from locally synchronized intelligence and shown both
overall and when linked to a finding, including links through merged
vulnerability groups. Publication dates must be known, and source freshness
is shown for an associated advisory. These lists are not filtered by the
dashboard filters and do not claim complete coverage of all published CVEs.

The findings page defaults to descending risk score, with unscored findings
last and a stable ID tie-breaker. Users can select newest-first instead; both
orders apply before pagination and preserve filters. The home page refreshes
automatically every 10 seconds while visible; if keyboard focus is inside the
live content, replacement is deferred until focus leaves it.

Dashboard localization is being introduced incrementally using Django gettext.
Use English source messages and add Spanish translations in
`src/ciclosec/web/locale/es/LC_MESSAGES/django.po`. Compile the catalog after
editing it with `msgfmt -o src/ciclosec/web/locale/es/LC_MESSAGES/django.mo
src/ciclosec/web/locale/es/LC_MESSAGES/django.po` and include the compiled
catalog in deployments. The account preference currently controls only
dashboard request localization; API, admin, event streams, and background
processes use the internal English default. Users can change their language and
theme in the interface section of `/settings/`; operational settings remain
restricted to superusers. Before sign-in, the login page uses the browser language
when it is English or Spanish, otherwise Spanish. Dashboard translations remain in progress. Color themes
are selected per account and are applied server-side before the page is shown.

The intelligence page also lists analysis tools and web-process infrastructure.
Historical versions come from at most 200 recent scans visible to the requesting
user. Each worker also attempts to record local executable versions at startup,
without inherited application credentials. Only superusers can see these
observations; at most 20 are shown, and they neither prove that a worker is still
running nor that the version remains installed. Image-isolated tools are not
probed by this mechanism. Superusers may
explicitly confirm a release lookup for supported tools. Each lookup sends an
unauthenticated request to the fixed GitHub API endpoint and records the actor,
source, result and timestamps. A release tag does not establish compatibility,
worker availability, rule freshness or vulnerability database freshness.
The dashboard cannot install or deploy tool updates.
The high-contrast theme increases contrast for text, controls, status indicators,
and scrollbars without changing the meanings of status colors.

## Repository scans

The setup scripts install checksum-verified Trivy and OSV-Scanner releases into
the project environment or application image, so the worker inherits both
executables on `PATH`. Their pinned versions are maintained in
`scripts/install_scanners.py`. The repository workflow uses Trivy to generate a
CycloneDX SBOM and scan for vulnerabilities and secrets; OSV-Scanner provides
an additional source scan. The worker records tool versions and normalized
findings rather than complete scanner output. Secret findings retain the rule,
file path, and line number, but not matched values or source lines.
Completed repository scans also record `metadata.source_results` for the SBOM,
OSV-Scanner, Trivy, and GitHub Dependabot. Each source is marked available or
unavailable; successful sources include a finding count, including zero. This
does not attest to local database freshness or network isolation.

### Scanner integration contract and extension boundaries

Finding scanners use `execute_finding_scanner` with an adapter that invokes
`run_process` and returns a `ProcessResult` and normalized findings. The
adapter owns executable detection, explicit arguments, timeout, output limits,
safe environment, parsing and redaction; the wrapper does not replace these
controls. It classifies `ScannerExecutionError` as unavailable and propagates
unexpected exceptions. Authorization must be checked before invoking each
operation, including version detection. A timeout does not cancel an already
running scan on user request.

Completed repository and image scans expose `metadata.scanner_executions` for
the OSV-Scanner and/or Trivy finding invocation. Each entry has `status`,
`finding_count` (null when unavailable), `duration_ms` (monotonic invocation
duration, excluding version detection), `version` (null if unavailable) and a
fixed diagnostic code on failure. Raw output and exception text are not kept
in these entries. The existing repository `source_results` and `tool_versions`
remain compatible. An image scan additionally exposes its Trivy finding
source in `source_results`. These entries are not produced when a scan fails
before reaching result persistence; SBOM generation and Dependabot are not
timed by this contract. A successful empty result is not proof of complete
coverage or up-to-date scanner databases.

Existing admission accepts only repository and local-image assets. Before
adding another kind, define its source model and immutable source snapshot,
input and destination validation, explicit authorization and revocation,
bounded execution, redacted normalized findings, API/MCP/UI representation,
audit and tests. Update the serializer and shared admission checks, scheduler,
worker dispatch and worker-side validation together: several current dispatch
branches assume every non-image asset is a repository and must not be reused
for an additional kind without an explicit fail-closed branch. Do not accept
an arbitrary URL or IP until destination, DNS, redirect and scope policies
are implemented. No new network scan is enabled by this foundation.

Repository and image scans support cancellation only while queued. IP and web
scans also support cooperative cancellation while running: the worker confirms
the terminal status after stopping. Web probes finish their current bounded
operation, and Spectral is stopped and cleaned up before confirming cancellation.
Requests can be recorded during an active probe after rechecking the operator and
project permissions; the target's authorization lock remains in place.
An unconfirmed Spectral cleanup produces a failure instead of cancellation.

### Optional Python lint with Ruff

Enable `scanning.execution.enable_ruff` in the administrator settings or the
local YAML to include Ruff in future repository scans. It is disabled by
default; enabling it does not change scans already being prepared. The Ruff
binary is a locked runtime dependency and must be present in the worker.
Ruff uses `--isolated`, `--no-cache`, `--no-fix` and the fixed `E4,E7,E9,F`
rule selection; repository Ruff configuration and gitignore files are not
used. Ruff's own default exclusions still apply. It reads local Python files
without applying fixes or sending source code to a service. The existing
repository checkout and other scanners may still use the network.

Findings have source `ruff` and kind `code_quality`; they are not CVEs and do
not receive a vulnerability risk score. Only the rule identifier, relative
path and line are retained, not Ruff's message, source snippets or fixes.
Duplicate rule/path/line entries are collapsed. A repository with no Python
files yields zero findings; zero does not establish complete coverage.
Unavailable Ruff or a version-query failure makes the scan partial and records
a fixed diagnostic. See `source_results` and `scanner_executions` for status,
count, duration and version.

### Optional Semgrep SAST

`scanning.execution.enable_semgrep` is disabled by default. When enabled on
Linux, the worker runs the bundled rules for Python subprocess calls with
`shell=True`, JavaScript/TypeScript `eval`, and Go `exec.Command("sh", "-c",
...)`. These are review signals, not proof of exploitability. This small rule
set is not comprehensive and may miss indirect calls or other languages.
Results use source `semgrep` and kind `code_security`; they are not CVE
findings and currently receive no vulnerability risk score.

The Docker image installs a separately locked Semgrep environment because its
MCP dependency conflicts with CicloSec's. Semgrep uses local bundled rules,
one worker, no autofix, no dependency builds, disabled metrics and version
checks, and an isolated temporary home without application credentials.
It does not fetch remote rules. These flags are not an operating-system
network sandbox; the other repository scanners and checkout may use the
network. The scan records only rule, relative path, line and fixed severity,
not source snippets, Semgrep messages or raw errors. Any reported Semgrep
errors make the source unavailable and the scan partial. Git ignore files are
not used. The worker checks that all supported filename extensions were scanned;
if Semgrep excludes one, including via its own ignore file or the 5 MiB file
limit, the source is unavailable rather than reporting complete coverage.

Native Windows execution is blocked: the tested Semgrep version attempted to
traverse outside the requested target. Use the Linux Docker worker for this
feature; a Windows worker reports the source unavailable instead of scanning.

### Optional generic-secret detection with Gitleaks

`scanning.execution.enable_gitleaks` is disabled by default. The Docker worker
contains Gitleaks 8.30.1. Native workers need a compatible `gitleaks` binary
on their PATH. CicloSec uses only its `generic-api-key` rule, an isolated
configuration and ignore file, redacted output, no symlink following and no
Git history. Repository-provided Gitleaks configuration and allow comments do
not disable this check. The process timeout and output limits apply.

The rule may detect false positives and overlap Trivy on the same line; each
source is kept separately. A finding retains only its fixed rule, relative
path and line, not the matched value or source line. A zero result does not
prove that no secrets are present. An unavailable tool or failed scan makes
the source unavailable and the overall scan partial. The Gitleaks command is
local, but this is not an operating-system network sandbox and other
repository scan operations may still access the network.

### Optional Dockerfile lint with Hadolint

`scanning.execution.enable_hadolint` is disabled by default. The Docker worker
contains Hadolint 2.15.1; native workers need a compatible binary on PATH. It
selects files named `Dockerfile`, `Dockerfile.*` or `*.Dockerfile`, with a
limit of 500 per snapshot. It uses an isolated configuration and disables
inline ignore pragmas. A Dockerfile symbolic link makes the source unavailable;
symbolic-link directories are not followed. No image is built and no source
file is modified.

Findings have source `hadolint` and kind `code_quality`, and retain only rule,
relative path and line. A match is a review signal rather than proof of a
vulnerability. A repository with no matching files produces zero findings
if Hadolint is available; failures and an exceeded limit make the scan partial.

### Optional offline IaC scanning with Checkov

`scanning.execution.enable_checkov` is enabled by default. This Linux-only
integration additionally requires `docker.enabled`, `docker.allow_local_daemon`
and an authorized repository scan. Build the image on the Docker daemon used by
the worker before enabling it:

```shell
docker build -t ciclosec-checkov:3.4.14-offline-v1 tools/checkov
```

The worker verifies the local image profile and resolves its immutable image ID
before execution. The profile label is not a signature; build only from the
trusted Dockerfile. The upstream image is pinned by digest and the two updated
Python dependencies are pinned and hash-checked. During scanning the snapshot
is copied to a temporary Docker volume, never mounted from the host. A helper
container prepares the copy; Checkov sees it read-only, with networking
disabled, no Linux capabilities, an unprivileged user, read-only root and
process, memory and time limits. Containers and their anonymous volume are
removed after use; daemon failures may prevent immediate cleanup and are
logged. The Docker daemon and its local storage must be trusted and protected.

Checkov analyzes Terraform, CloudFormation and Kubernetes files in the local
snapshot; it does not download external modules or render Helm/Kustomize
projects. Its source is marked
available when it produces a valid result, but the overall scan remains
partial because external-module coverage cannot be verified. Parsing errors,
suppressed checks, unsupported target permissions, symlinks, missing image,
failed cleanup or execution errors make the source unavailable. Root
`.checkov.yaml` and `.checkov.yml` files are removed from the temporary copy,
not the repository, so repository configuration cannot suppress checks.
Results contain only rule, relative path and line; they have source `checkov`
and kind `code_security`.

The image is not vulnerability-free: a Trivy scan on 2026-12-05 found no
critical and 64 high findings without a reported fix after remediation.
Isolation reduces exposure but does not eliminate those risks; reassess the
image and its advisories before enabling it and when rebuilding it.

### Offline OpenAPI linting

For web services with an explicitly uploaded OpenAPI document, build the
Spectral image on the worker's trusted Docker daemon:

```shell
docker build -t ciclosec-spectral:6.15.0-offline-v1 tools/spectral
```

The worker needs `docker.enabled` and `docker.allow_local_daemon`; this does
not grant daemon access where it was not already configured. Spectral runs in
an isolated, network-disabled container with bounded resources, and uses a
small fixed ruleset. Documents can contain sensitive data and are stored in the
database, not returned by the API. See [the adapter guide](../tools/spectral/README.md)
and [API documentation](API.md) for limitations, upload and removal.

Repository snapshots and Dependabot alerts are read from GitHub. Configure a
fine-grained token locally through the environment variable named by
`github.token_env` (default: `CICLOSEC_GITHUB_TOKEN`) or a repository's
`credential_env` authorized in `github.allowed_credential_envs`. Never authorize
database, Django or other non-GitHub secrets as token variables. Grant only
**Contents: read** and **Dependabot alerts: read**
for the authorized repository. Never put the token in source control or send
it in chat. GitHub snapshots are downloaded to temporary storage and removed
after the scan. Dependabot requests reject redirects and pagination links
outside the expected GitHub API endpoint; a rejection leaves the scan partial.
The archive download accepts the initial GitHub API redirect only to
`codeload.github.com`, without forwarding the token, and rejects subsequent
redirects. A rejection fails the checkout.
For new failed checkouts, scan diagnostics include the checkout stage and,
when available, the HTTP status. They do not retain response bodies, redirect
URLs, exception text, or credentials. Earlier scans retain their original
generic diagnostic.

Repository scans do not provide a fully offline workflow: retrieving a
registered repository and querying Dependabot still require GitHub access. To
avoid scanner-side network requests, set
`scanning.execution.repository_scanner_use_local_databases: true`. OSV-Scanner
then uses `osv-scanner scan source --offline`, which requires a previously
populated local database. OSV-Scanner 2.7.1 expects the option after `scan source`;
placing it before the subcommands can interpret `scan` as a directory. Trivy
skips vulnerability/Java database updates, package-identification
requests, version checks, and telemetry. A missing local database can make a
source unavailable or fail required SBOM generation. CicloSec always marks a
completed scan partial because it does not verify database freshness. The mode
is not a network sandbox.

Configure `repository_scanner_osv_db_cache_directory` and
`repository_scanner_trivy_cache_directory` to explicit preloaded cache paths.
The worker diagnostic command reports whether the OSV ecosystem archives and
Trivy vulnerability database are present. It does not download or update
databases and does not claim that detected files are current.

With the setting disabled, the pinned OSV-Scanner 2.7.1 documentation says it
sends package names, versions, ecosystems and file hashes to `osv.dev`;
dependency resolution may also query `deps.dev` and package registries. It says
source code is not sent. Trivy 0.76.2 may download vulnerability and Java
databases from OCI registries, query Maven Central for Java package
identification, and contact `check.trivy.dev` for telemetry and update checks.
These are documented destinations, not a guarantee that every network request
has been measured. GitHub API requests include the configured token and
repository identity; the archive download from `codeload.github.com` does not
forward the token.
See the pinned [OSV-Scanner privacy](https://github.com/google/osv-scanner/blob/v2.7.1/README.md#data-sources-and-privacy),
[Trivy connectivity](https://github.com/aquasecurity/trivy/blob/v0.76.2/docs/guide/advanced/air-gap.md)
and [Trivy telemetry](https://github.com/aquasecurity/trivy/blob/v0.76.2/docs/guide/advanced/telemetry.md)
documentation.

The setting
`scanning.execution.allow_repository_scanners_with_network` defaults to
`false`. When disabled in the web process, new repository scan and schedule
requests return HTTP 403 with code `repository_scanner_network_not_authorized`.
When a due repository schedule is processed, it pauses and requires explicit
resumption if the setting is disabled. Updated workers check this permission
before checkout, each scanner invocation, version checks and Dependabot access.
They also recheck Docker permissions before each local image inspection or image
scan. If authorization has been revoked, the scan fails with its corresponding
diagnostic and partial outputs are not persisted. This global repository opt-in
applies to every repository handled by the process.

This setting authorizes execution; it is not a firewall, does not verify
destinations or prevent transmission, and does not apply to image scans or
other network traffic. The local-database option only changes OSV-Scanner and
Trivy; it does not make repository checkout or Dependabot offline. Update and
configure the web process, Beat and **every** worker consistently. Updated
processes resolve this permission from the database, but the web process cannot
verify that every instance is updated. Checks cannot interrupt an operation
already started or eliminate the race between a check and an external call;
individual HTTP requests within a running operation are not independently
checked. Restarting workers does not undo network access by already running
processes. If configuration storage becomes unavailable during a scan, the
worker propagates the error and does not start the next checked operation; the
scan may remain marked running. Follow the [manual recovery procedure](IMPLEMENTATION.md)
only after all workers and scanner processes have stopped.

On-demand scan requests are disabled by default. To enable them, set
`scanning.execution.allow_on_demand: true` in the local
`config/ciclosec.yaml`, then start the web process and Celery worker. An
authenticated `POST /api/scans/` with an asset ID queues a repository scan;
`GET /api/scans/` and `GET /api/findings/` expose recorded results. Only use
this workflow for repositories you are authorized to scan. A scan is marked
partial when an optional scanner or Dependabot lookup is unavailable; a
required Trivy SBOM failure marks it failed. Malformed Trivy vulnerability or
secret list fields make the repository scan partial rather than reporting
zero findings; the SBOM and results from other sources are retained.
The generated SBOM is validated before starting optional scanners or fetching
Dependabot alerts. An invalid SBOM fails the scan without starting those
steps; generating the SBOM itself may still use the network.

## Intelligence synchronization

The GitHub Advisories provider reads reviewed global advisories from GitHub's
public API and does not require a GitHub token. The first run imports advisories
modified in the preceding 30 days; later runs use an overlapping two-day
modified-date window. This is intentionally reported as recent coverage, not a
complete historical GitHub Advisory Database import. Provider runs are
scheduled by Celery using `intelligence.providers.github_advisories` in the
local configuration.

The NVD provider uses the public CVE API without an API key, requests modified
records in windows capped at 120 days, and pauses between requests to respect
the unauthenticated rate limit. Its initial and incremental windows cover
recently modified records only; they do not represent a full historical NVD
import. Configure its schedule with `intelligence.providers.nvd`.

Different providers can run concurrently and may contend on shared advisory
identities. PostgreSQL deadlocks roll back the whole provider attempt and are
retried with bounded backoff; repeated deadlocks eventually fail. Manual
request status reflects the retry or failure. Long imports can still contend
and retrying does not guarantee completion.

The EPSS provider downloads the public feed without transmitting the locally
known CVE identifiers, then matches scores for those identifiers locally. It
processes at most 100 batches of 50 identifiers per run and resumes the
remainder through Celery. Missing scores are retained and feed completeness
is unverified. Successful batches still count as provider updates; this is
separate from global coverage. Coverage is limited to known CVEs, not the global
CVE catalog. The intelligence page links each provider to its version or
source date, record totals, coverage, and recent synchronization history.

OSV accepts records up to 8 MiB, imports at most 200 modified records per batch and schedules a bounded chain
of up to ten batches per task delivery during bootstrap. If the checkpoint is
still incomplete after a chain, another bounded chain is scheduled after a
one-minute cooldown. A successful partial batch updates freshness while the
cursor continues to report incomplete historical coverage.

When an OSV record aliases multiple distinct CVEs (or repeats an equivalence
that was previously reversed), CicloSec stores the advisory against its primary
identifier without merging those vulnerabilities. It marks the run partial,
keeps coverage incomplete, records the affected OSV IDs in the run history, and
continues advancing the checkpoint so one ambiguous record cannot block the
rest of the feed. The provider detail page retains a review warning.

After provider synchronization, CicloSec reevaluates persisted findings and
their linked SBOM occurrences without invoking asset scanners. Package-level
OSV and GitHub advisory evidence is used for applicability. NVD CPE entries
contribute CVSS signals but are not treated as package matches. Exact OSV
versions and simple numeric dotted version ranges are evaluated; unsupported
ecosystems, version syntax, or missing versions remain potential or pending
verification rather than being marked affected.
Without a linked SBOM occurrence, scanner-reported package versions are not
treated as verified versions for applicability. Repository scans with an
empty SBOM and dependency findings are partial with an explicit diagnostic.

Risk priorities use policy `risk-v1`: CVSS contributes up to 40 points,
EPSS up to 20, CISA KEV adds 25, internet exposure adds 10, and production
environment adds 5, capped at 100. Levels are critical (80+), high (60–79),
medium (35–59), low (15–34), and informational (below 15). No usable CVSS,
EPSS, or KEV signal produces an unknown score, not a low-risk score. Findings
that are not affected or not applicable do not receive a risk score. The
explanation and factors expose the policy version and freshness of every
intelligence source; scores based on unconfirmed applicability are provisional.
The read-only `/api/findings/` endpoint includes affected status, confidence,
evaluation time, and the risk assessment.

## Local container image scans

Image scans are disabled unless all of the following are true in the local
`config/ciclosec.yaml`: `scanning.execution.allow_on_demand`,
`docker.enabled`, and `docker.allow_local_daemon` are enabled, and the exact
image reference is listed under `docker.images`. The image must already exist
in the local Docker daemon. CicloSec resolves its immutable Docker image ID,
then asks Trivy to use only the `docker` image source; it does not pull from or
scan remote registries. Trivy vulnerability-database updates may still use the
network.

The scan records the Docker image ID (`sha256` digest) alongside the
configured tag, so tag changes do not replace the identity of the scanned
content. Trivy's temporary cache is removed after the scan. Use the
authenticated `POST /api/scans/` endpoint with the container-image asset ID
to queue the scan. A missing local image, disabled daemon access, or an image
reference outside the allowlist fails closed.

## Quality checks

```powershell
uv run pytest
uv run ruff check
uv run ruff format --check
uv run mypy src/ciclosec
uv run pre-commit run --all-files
uv run mkdocs build --strict
```

In Docker mode, the same tools are available in the local app image. Run checks
with `docker compose exec web uv run --no-sync ...`; direct output/cache
directories to `/tmp` when a tool needs to write files.

For local container-image scans, the worker image includes the Docker CLI and
Compose mounts `/var/run/docker.sock` only into the worker. The worker process
retains its non-root `ciclosec` identity and the application still requires
`docker.enabled`, `docker.allow_local_daemon`, and an exact
`docker.images[].reference` allowlist entry. Mounting the daemon socket grants
daemon-level capability; it must be limited to a dedicated worker.

`uv.lock` records the resolved dependency set. Run `uv lock` after intentional
dependency changes and commit the updated lock file.

The local MCP server is available through `uv run ciclosec-mcp`; it is read-only
by default, with optional authenticated scan requests, intelligence
synchronization and finding decisions. See the [MCP guide](MCP.md) for its
tool list and host configuration.
