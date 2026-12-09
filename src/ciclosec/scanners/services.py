"""Repository scan orchestration, SBOM ingestion, and finding persistence."""

from __future__ import annotations

import hashlib
import logging
import tempfile
from collections.abc import Iterable
from functools import partial
from pathlib import Path

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.models import Asset, ContainerImage, Repository
from ciclosec.common.config import (
    ConfigurationError,
    GitHubCredentialNotAuthorized,
    resolve_environment_value,
)
from ciclosec.common.settings_service import get_effective_config
from ciclosec.findings.models import Finding
from ciclosec.findings.services import (
    CorrelationError,
    ensure_finding_identity,
    reevaluate_findings,
)
from ciclosec.intelligence.merging import MergeConflict, lock_alias_roots, root_id
from ciclosec.intelligence.models import Vulnerability, VulnerabilityAlias
from ciclosec.inventory.models import ComponentOccurrence
from ciclosec.inventory.sbom import SBOMValidationError, ingest_sbom, parse_sbom
from ciclosec.notifications.models import NotificationRoute
from ciclosec.notifications.services import notification_severity, record_event
from ciclosec.scanners.adapters import (
    FindingScanResult,
    NormalizedFinding,
    execute_finding_scanner,
    inspect_local_scanner_databases,
    resolve_local_docker_image,
    run_gitleaks,
    run_hadolint,
    run_osv_scanner,
    run_ruff,
    run_semgrep,
    run_trivy_findings,
    run_trivy_image_findings,
    run_trivy_image_sbom,
    run_trivy_sbom,
    scanner_version,
    semgrep_version,
)
from ciclosec.scanners.checkov import CHECKOV_SCOPE_WARNING, CHECKOV_VERSION, run_checkov
from ciclosec.scanners.github import (
    GitHubCheckoutError,
    checkout_github_repository,
    list_dependabot_alerts,
)
from ciclosec.scanners.process import ScannerExecutionError
from ciclosec.scans.models import ScanRun
from ciclosec.scans.services import lock_scan_capacity_gate

logger = logging.getLogger(__name__)


class ScanAlreadyClaimed(ScannerExecutionError):
    """A scan was already claimed or completed by an earlier delivery."""

    def __init__(self, scan: ScanRun) -> None:
        super().__init__("Only queued scans can be started")
        self.scan = scan


class ScanCapacityExceeded(ScannerExecutionError):
    """The configured global scan capacity is currently occupied."""


def _component_occurrences(scan_run: ScanRun) -> dict[tuple[str, str], list[ComponentOccurrence]]:
    occurrences: dict[tuple[str, str], list[ComponentOccurrence]] = {}
    for occurrence in ComponentOccurrence.objects.filter(
        sbom_document__scan_run=scan_run
    ).select_related("component"):
        key = (occurrence.component.name.casefold(), occurrence.version.casefold())
        occurrences.setdefault(key, []).append(occurrence)
    return occurrences


def _resolve_vulnerability(identifiers: Iterable[str]) -> Vulnerability | None:
    aliases = list(
        VulnerabilityAlias.objects.filter(identifier__in=set(identifiers)).select_related(
            "vulnerability"
        )
    )
    try:
        lock_alias_roots(aliases)
    except MergeConflict as error:
        raise ScannerExecutionError(str(error)) from error
    vulnerability_ids = {root_id(alias.vulnerability) for alias in aliases}
    if len(vulnerability_ids) > 1:
        raise ScannerExecutionError("Scanner vulnerability identifiers conflict with intelligence")
    return aliases[0].vulnerability if aliases else None


def persist_findings(
    scan_run: ScanRun,
    findings: Iterable[NormalizedFinding],
) -> int:
    """Persist scanner findings without raw secret values or complete tool output."""
    if scan_run.status not in {ScanRun.Status.SUCCEEDED, ScanRun.Status.PARTIAL}:
        raise ScannerExecutionError("Findings require a completed or partial scan")
    occurrences = _component_occurrences(scan_run)
    created = 0
    with transaction.atomic():
        for item in findings:
            if item.kind != Finding.Kind.VULNERABILITY:
                occurrence = None
                vulnerability = None
            else:
                matches = occurrences.get(
                    (item.package_name.casefold(), item.package_version.casefold()),
                    [],
                )
                occurrence = matches[0] if len(matches) == 1 else None
                vulnerability = _resolve_vulnerability((item.external_id, *item.aliases))
            finding, was_created = Finding.objects.update_or_create(
                scan_run=scan_run,
                fingerprint=item.fingerprint,
                defaults={
                    "asset": scan_run.asset,
                    "component_occurrence": occurrence,
                    "vulnerability": vulnerability,
                    "source": item.source,
                    "kind": item.kind,
                    "external_id": item.external_id,
                    "package_name": item.package_name,
                    "package_version": item.package_version,
                    "severity": item.severity,
                    "title": item.title,
                    "affected_range": item.affected_range,
                    "fixed_version": item.fixed_version,
                    "source_path": item.source_path,
                    "line_number": item.line_number,
                    "evidence": {
                        **item.evidence,
                        **({"aliases": list(dict.fromkeys(item.aliases))} if item.aliases else {}),
                    },
                },
            )
            identity = ensure_finding_identity(finding)
            if (
                was_created
                and item.kind == Finding.Kind.VULNERABILITY
                and scan_run.asset.project_id is not None
            ):
                canonical_id = (
                    item.external_id
                    or (vulnerability.canonical_id if vulnerability is not None else "")
                )
                record_event(
                    event_type=NotificationRoute.EventType.NEW_VULNERABILITY,
                    dedupe_key=(
                        f"new-vulnerability:{identity.pk}"
                        if identity is not None
                        else f"new-finding:{finding.pk}"
                    ),
                    project_id=scan_run.asset.project_id,
                    severity=notification_severity(item.severity),
                    payload={
                        "finding_id": finding.pk,
                        "asset_id": scan_run.asset_id,
                        "scan_run_id": scan_run.pk,
                        "vulnerability_id": canonical_id,
                    },
                )
            created += int(was_created)
    return created


def _reevaluate_scan_findings(scan_run: ScanRun) -> None:
    if scan_run.status not in {ScanRun.Status.SUCCEEDED, ScanRun.Status.PARTIAL}:
        return
    try:
        reevaluate_findings(scan_run_id=scan_run.pk)
    except CorrelationError:
        scan_run.status = ScanRun.Status.PARTIAL
        scan_run.warnings = [*scan_run.warnings, "Finding correlation unavailable."]
        _add_diagnostic(scan_run, ScanRun.Diagnostic.CORRELATION_UNAVAILABLE)
        scan_run.save(update_fields=["status", "warnings", "metadata"])


def _dependabot_finding(alert: dict[str, object]) -> NormalizedFinding:
    number = alert.get("number")
    dependency = alert.get("dependency")
    advisory = alert.get("security_advisory")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or not isinstance(dependency, dict)
        or not isinstance(advisory, dict)
    ):
        raise ScannerExecutionError("GitHub returned an invalid Dependabot alert")
    package_data = dependency.get("package")
    if not isinstance(package_data, dict):
        raise ScannerExecutionError("GitHub Dependabot alert has no package identity")
    package_name_value = package_data.get("name")
    ecosystem_value = package_data.get("ecosystem")
    identifier_value = advisory.get("cve_id") or advisory.get("ghsa_id")
    if not isinstance(package_name_value, str) or not package_name_value:
        raise ScannerExecutionError("GitHub Dependabot alert has incomplete advisory data")
    if not isinstance(ecosystem_value, str) or not ecosystem_value:
        raise ScannerExecutionError("GitHub Dependabot alert has incomplete advisory data")
    if not isinstance(identifier_value, str) or not identifier_value:
        raise ScannerExecutionError("GitHub Dependabot alert has incomplete advisory data")
    package_name = package_name_value
    ecosystem = ecosystem_value
    identifier = identifier_value
    summary = advisory.get("summary")
    vulnerability = alert.get("security_vulnerability")
    if not isinstance(vulnerability, dict):
        raise ScannerExecutionError("GitHub Dependabot alert has no vulnerability range")
    version_range = vulnerability.get("vulnerable_version_range")
    if not isinstance(version_range, str):
        raise ScannerExecutionError("GitHub Dependabot alert has an invalid affected range")
    first_patched = vulnerability.get("first_patched_version")
    fixed_version_value = (
        first_patched.get("identifier") if isinstance(first_patched, dict) else None
    )
    fixed_version = fixed_version_value if isinstance(fixed_version_value, str) else ""
    source_path = dependency.get("manifest_path")
    if not isinstance(source_path, str):
        source_path = ""
    external_id = identifier[:255]
    fingerprint = hashlib.sha256(f"github-dependabot:{number}".encode()).hexdigest()
    return NormalizedFinding(
        source="github_dependabot",
        kind=Finding.Kind.VULNERABILITY,
        fingerprint=fingerprint,
        external_id=external_id,
        package_name=package_name[:512],
        package_version="",
        severity=str(vulnerability.get("severity", "UNKNOWN")).upper()[:24],
        title=summary[:1024] if isinstance(summary, str) else external_id,
        affected_range=version_range[:4096],
        fixed_version=fixed_version[:512],
        source_path=source_path[:2048],
        line_number=None,
        evidence={"ecosystem": ecosystem[:128], "alert_number": number},
        aliases=(str(advisory.get("ghsa_id", "")),),
    )


def _add_diagnostic(scan_run: ScanRun, code: ScanRun.Diagnostic) -> None:
    if not isinstance(scan_run.metadata, dict):
        raise ScannerExecutionError("Scan metadata is invalid")
    codes = scan_run.metadata.get("diagnostic_codes", [])
    if not isinstance(codes, list) or any(not isinstance(item, str) for item in codes):
        raise ScannerExecutionError("Scan diagnostic metadata is invalid")
    if code not in codes:
        scan_run.metadata = {**scan_run.metadata, "diagnostic_codes": [*codes, code]}


def _record_failure(scan_run: ScanRun, message: str, code: ScanRun.Diagnostic) -> None:
    scan_run.status = ScanRun.Status.FAILED
    scan_run.finished_at = timezone.now()
    scan_run.error_summary = message[:1000]
    _add_diagnostic(scan_run, code)
    scan_run.save(update_fields=["status", "finished_at", "error_summary", "metadata"])


def _start_scan(scan_run_id: int, *, kind: str | tuple[str, ...], scanner_name: str) -> ScanRun:
    with transaction.atomic():
        from ciclosec.workflows.scan_actions import authorize_scan_start

        authorized, workflow_project_id = authorize_scan_start(scan_run_id)
        scan_run = ScanRun.objects.select_for_update().get(pk=scan_run_id)
        if scan_run.status != ScanRun.Status.QUEUED:
            if scan_run.status in ScanRun.Status.values:
                raise ScanAlreadyClaimed(scan_run)
            raise ScannerExecutionError("Only queued scans can be started")
        asset = Asset.objects.select_for_update().get(pk=scan_run.asset_id)
        scan_run.asset = asset
        if not authorized or (
            workflow_project_id is not None and asset.project_id != workflow_project_id
        ):
            scan_run.status = ScanRun.Status.CANCELLED
            scan_run.finished_at = timezone.now()
            scan_run.error_summary = "Workflow scan authorization is no longer valid."
            scan_run.save(update_fields=["status", "finished_at", "error_summary"])
        elif not asset.enabled:
            _record_failure(
                scan_run,
                "Asset is disabled; scan was not started",
                ScanRun.Diagnostic.ASSET_DISABLED,
            )
        elif asset.kind not in ((kind,) if isinstance(kind, str) else kind):
            _record_failure(
                scan_run,
                "Asset type does not match the requested scan",
                ScanRun.Diagnostic.ASSET_KIND_MISMATCH,
            )
        else:
            lock_scan_capacity_gate()
            limit = get_effective_config().scanning.execution.max_concurrent_scans
            if ScanRun.objects.filter(status=ScanRun.Status.RUNNING).count() >= limit:
                raise ScanCapacityExceeded("Scan capacity is currently occupied")
            scan_run.scanner_name = scanner_name
            scan_run.status = ScanRun.Status.RUNNING
            scan_run.started_at = timezone.now()
            scan_run.save(update_fields=["scanner_name", "status", "started_at"])
        return scan_run


def _record_repository_source(scan_run: ScanRun, repository: Repository) -> None:
    scan_run.metadata = {
        **scan_run.metadata,
        "repository_source": {
            "provider": repository.provider,
            "owner": repository.owner,
            "repository": repository.repository_name,
            "ref": repository.ref,
        },
    }
    scan_run.save(update_fields=["metadata"])


def _workflow_repository_token(scan_run_id: int) -> str | None:
    from ciclosec.workflows.definitions import ScanStep, WorkflowDefinition
    from ciclosec.workflows.models import WorkflowScanAttempt
    from ciclosec.workflows.secret_actions import (
        WorkflowSecretError,
        resolve_secret_value,
    )

    attempt = (
        WorkflowScanAttempt.objects.select_related("step__run__version")
        .filter(scan_id=scan_run_id)
        .first()
    )
    if attempt is None:
        return None
    definition = WorkflowDefinition.model_validate(attempt.step.run.version.definition)
    step = next(step for step in definition.steps if step.id == attempt.step.step_id)
    if not isinstance(step, ScanStep) or step.credential_secret_provider is None:
        return None
    try:
        return resolve_secret_value(
            step.credential_secret_provider, step.credential_secret_name or ""
        )
    except (WorkflowSecretError, PermissionDenied, ValidationError, ConfigurationError):
        raise ScannerExecutionError("Workflow repository credential is unavailable") from None


def _create_scan_directory(scan_run: ScanRun, *, kind: str) -> Path | None:
    if not isinstance(scan_run.metadata, dict):
        raise ScannerExecutionError("Scan metadata is invalid")
    try:
        directory = Path(tempfile.mkdtemp(prefix=f"ciclosec-{kind}-scan-{scan_run.pk}-"))
    except OSError:
        _record_failure(
            scan_run,
            "Could not create the scan temporary directory; check worker space and permissions.",
            ScanRun.Diagnostic.TEMPORARY_DIRECTORY_UNAVAILABLE,
        )
        return None
    logger.warning("Scan %s: temporary directory %s retained", scan_run.pk, directory.name)
    scan_run.metadata = {
        **scan_run.metadata,
        "temporary_directory_retained": True,
        "temporary_directory_name": directory.name,
    }
    scan_run.save(update_fields=["metadata"])
    return directory


def _repository_scanners_authorized(scan_run: ScanRun) -> bool:
    if get_effective_config().scanning.execution.allow_repository_scanners_with_network:
        return True
    _record_failure(
        scan_run,
        "Repository scanners with possible network access are not authorized by worker "
        "configuration (scanning.execution.allow_repository_scanners_with_network).",
        ScanRun.Diagnostic.REPOSITORY_SCANNER_NETWORK_NOT_AUTHORIZED,
    )
    return False


def _image_scanning_authorized(scan_run: ScanRun) -> bool:
    docker = get_effective_config().docker
    if docker.enabled and docker.allow_local_daemon:
        return True
    _record_failure(
        scan_run,
        "Local Docker image scanning is disabled by configuration",
        ScanRun.Diagnostic.IMAGE_SCANNING_DISABLED,
    )
    return False


def scan_repository_checkout(scan_run: ScanRun, root: Path) -> ScanRun:
    """Scan an already authorized local repository checkout."""
    if not root.resolve().is_dir():
        raise ScannerExecutionError("Repository checkout directory does not exist")
    scan_run = _start_scan(
        scan_run.pk, kind=Asset.Kind.REPOSITORY, scanner_name="repository-security"
    )
    if scan_run.status != ScanRun.Status.RUNNING:
        return scan_run
    if isinstance(scan_run.metadata, dict) and "scheduled_source" in scan_run.metadata:
        _record_failure(
            scan_run,
            "Scheduled scans require their authorized registered source",
            ScanRun.Diagnostic.SCHEDULED_SOURCE_CHANGED,
        )
        return scan_run
    repository = Repository.objects.filter(asset=scan_run.asset).first()
    if repository is not None:
        _record_repository_source(scan_run, repository)
    return _scan_repository_checkout(scan_run, root, repository)


def _scan_repository_checkout(
    scan_run: ScanRun,
    root: Path,
    repository: Repository | None,
    credential_token: str | None = None,
) -> ScanRun:
    if not _repository_scanners_authorized(scan_run):
        return scan_run
    if repository is not None and credential_token is None:
        try:
            settings.CICLOSEC_CONFIG.github.credential_name(repository.credential_env)
        except GitHubCredentialNotAuthorized:
            _record_failure(
                scan_run,
                "Repository credential variable is not authorized by worker configuration",
                ScanRun.Diagnostic.CREDENTIAL_NOT_AUTHORIZED,
            )
            return scan_run
    config = get_effective_config().scanning.execution
    timeout_seconds = config.timeout_seconds
    use_local_databases = config.repository_scanner_use_local_databases

    warnings: list[str] = []
    normalized_findings: list[NormalizedFinding] = []
    source_results: dict[str, dict[str, int | str | None]] = {}
    scanner_results: dict[str, FindingScanResult] = {}
    local_database_status: dict[str, dict[str, object]] = {}
    if use_local_databases:
        local_database_status = inspect_local_scanner_databases(
            osv_cache_directory=(config.repository_scanner_osv_db_cache_directory),
            trivy_cache_directory=(config.repository_scanner_trivy_cache_directory),
        )
        unavailable = [
            name for name, status in local_database_status.items() if not status["available"]
        ]
        if unavailable:
            warnings.append(
                "Local scanner database cache unavailable: "
                + ", ".join(name for name in unavailable)
            )
            _add_diagnostic(
                scan_run,
                ScanRun.Diagnostic.SCANNER_DATABASE_CACHE_UNAVAILABLE,
            )
    if not _repository_scanners_authorized(scan_run):
        return scan_run
    try:
        if use_local_databases:
            sbom_result, sbom = run_trivy_sbom(
                root,
                timeout_seconds=timeout_seconds,
                offline=True,
                cache_directory=config.repository_scanner_trivy_cache_directory,
            )
        else:
            sbom_result, sbom = run_trivy_sbom(root, timeout_seconds=timeout_seconds)
    except (ScannerExecutionError, SBOMValidationError):
        _record_failure(
            scan_run,
            "Required repository SBOM scan failed.",
            ScanRun.Diagnostic.REPOSITORY_SBOM_FAILED,
        )
        return scan_run

    try:
        parsed_sbom = parse_sbom("cyclonedx", sbom)
    except SBOMValidationError:
        _record_failure(
            scan_run, "Generated SBOM failed validation.", ScanRun.Diagnostic.SBOM_INVALID
        )
        return scan_run

    source_results["sbom"] = {"status": "available"}
    for source_key, scanner_name, runner in (
        ("osv_scanner", "OSV-Scanner", run_osv_scanner),
        ("trivy", "Trivy", run_trivy_findings),
    ):
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        if use_local_databases:
            cache_directory = (
                config.repository_scanner_osv_db_cache_directory
                if source_key == "osv_scanner"
                else config.repository_scanner_trivy_cache_directory
            )
            run_source = partial(
                runner,
                root,
                timeout_seconds=timeout_seconds,
                offline=True,
                cache_directory=cache_directory,
            )
        else:
            run_source = partial(runner, root, timeout_seconds=timeout_seconds)
        result = execute_finding_scanner(run_source)
        scanner_results[source_key] = result
        source_results[source_key] = result.source_result()
        if result.findings is not None:
            normalized_findings.extend(result.findings)
        else:
            warnings.append(f"{scanner_name} scan unavailable.")
            _add_diagnostic(
                scan_run,
                ScanRun.Diagnostic.OSV_UNAVAILABLE
                if source_key == "osv_scanner"
                else ScanRun.Diagnostic.TRIVY_UNAVAILABLE,
            )

    if config.enable_ruff:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        ruff_result = execute_finding_scanner(
            partial(run_ruff, root, timeout_seconds=timeout_seconds)
        )
        scanner_results["ruff"] = ruff_result
        source_results["ruff"] = ruff_result.source_result()
        if ruff_result.findings is not None:
            normalized_findings.extend(ruff_result.findings)
        else:
            warnings.append("Ruff scan unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.RUFF_UNAVAILABLE)

    if config.enable_semgrep:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        semgrep_result = execute_finding_scanner(
            partial(run_semgrep, root, timeout_seconds=timeout_seconds)
        )
        scanner_results["semgrep"] = semgrep_result
        source_results["semgrep"] = semgrep_result.source_result()
        if semgrep_result.findings is not None:
            normalized_findings.extend(semgrep_result.findings)
        else:
            warnings.append("Semgrep scan unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.SEMGREP_UNAVAILABLE)

    if config.enable_gitleaks:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        gitleaks_result = execute_finding_scanner(
            partial(run_gitleaks, root, timeout_seconds=timeout_seconds)
        )
        scanner_results["gitleaks"] = gitleaks_result
        source_results["gitleaks"] = gitleaks_result.source_result()
        if gitleaks_result.findings is not None:
            normalized_findings.extend(gitleaks_result.findings)
        else:
            warnings.append("Gitleaks scan unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.GITLEAKS_UNAVAILABLE)

    if config.enable_hadolint:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        hadolint_result = execute_finding_scanner(
            partial(run_hadolint, root, timeout_seconds=timeout_seconds)
        )
        scanner_results["hadolint"] = hadolint_result
        source_results["hadolint"] = hadolint_result.source_result()
        if hadolint_result.findings is not None:
            normalized_findings.extend(hadolint_result.findings)
        else:
            warnings.append("Hadolint scan unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.HADOLINT_UNAVAILABLE)

    if config.enable_checkov:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        docker_config = get_effective_config().docker
        if docker_config.enabled and docker_config.allow_local_daemon:
            checkov_result = execute_finding_scanner(
                partial(run_checkov, root, timeout_seconds=timeout_seconds)
            )
        else:
            checkov_result = FindingScanResult(findings=None, duration_ms=0)
        scanner_results["checkov"] = checkov_result
        source_results["checkov"] = checkov_result.source_result()
        source_results["checkov"]["scope"] = "local_snapshot"
        if checkov_result.findings is not None:
            normalized_findings.extend(checkov_result.findings)
            warnings.append(CHECKOV_SCOPE_WARNING)
            _add_diagnostic(scan_run, ScanRun.Diagnostic.CHECKOV_PARTIAL_SCOPE)
        else:
            if not (docker_config.enabled and docker_config.allow_local_daemon):
                warnings.append("Checkov scan unavailable: local Docker daemon is not authorized.")
            else:
                warnings.append("Checkov scan unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.CHECKOV_UNAVAILABLE)

    tool_versions: dict[str, str] = {}
    if config.enable_checkov and scanner_results["checkov"].findings is not None:
        tool_versions["checkov"] = f"checkov {CHECKOV_VERSION}"
    executables: tuple[str, ...] = ("trivy", "osv-scanner")
    if config.enable_ruff:
        executables += ("ruff",)
    if config.enable_semgrep:
        executables += ("semgrep",)
    if config.enable_gitleaks:
        executables += ("gitleaks",)
    if config.enable_hadolint:
        executables += ("hadolint",)
    for executable in executables:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        try:
            if executable == "semgrep":
                tool_versions[executable] = semgrep_version(root, timeout_seconds=timeout_seconds)
            else:
                tool_versions[executable] = scanner_version(
                    executable,
                    root,
                    timeout_seconds=timeout_seconds,
                )
        except ScannerExecutionError:
            warnings.append(f"{executable} version unavailable.")
            diagnostics = {
                "trivy": ScanRun.Diagnostic.TRIVY_VERSION_UNAVAILABLE,
                "osv-scanner": ScanRun.Diagnostic.OSV_VERSION_UNAVAILABLE,
                "ruff": ScanRun.Diagnostic.RUFF_VERSION_UNAVAILABLE,
                "semgrep": ScanRun.Diagnostic.SEMGREP_VERSION_UNAVAILABLE,
                "gitleaks": ScanRun.Diagnostic.GITLEAKS_VERSION_UNAVAILABLE,
                "hadolint": ScanRun.Diagnostic.HADOLINT_VERSION_UNAVAILABLE,
            }
            _add_diagnostic(scan_run, diagnostics[executable])

    if repository is None:
        warnings.append("Dependabot alerts unavailable: repository configuration is missing")
        source_results["github_dependabot"] = {
            "status": "unavailable",
            "finding_count": None,
        }
        _add_diagnostic(scan_run, ScanRun.Diagnostic.DEPENDABOT_UNAVAILABLE)
    else:
        if not _repository_scanners_authorized(scan_run):
            return scan_run
        try:
            if credential_token is None:
                credential_name = settings.CICLOSEC_CONFIG.github.credential_name(
                    repository.credential_env
                )
                token = resolve_environment_value(credential_name)
            else:
                token = credential_token
            if not _repository_scanners_authorized(scan_run):
                return scan_run
            alerts = list_dependabot_alerts(
                repository.owner,
                repository.repository_name,
                token,
            )
            dependabot_findings = [_dependabot_finding(alert) for alert in alerts]
            normalized_findings.extend(dependabot_findings)
            source_results["github_dependabot"] = {
                "status": "available",
                "finding_count": len(alerts),
            }
        except GitHubCredentialNotAuthorized:
            _record_failure(
                scan_run,
                "Repository credential variable is not authorized by worker configuration",
                ScanRun.Diagnostic.CREDENTIAL_NOT_AUTHORIZED,
            )
            return scan_run
        except (ScannerExecutionError, ConfigurationError):
            warnings.append(
                "Dependabot alerts unavailable; check repository permissions, "
                "Dependabot alerts: read access, and whether alerts are enabled."
            )
            source_results["github_dependabot"] = {
                "status": "unavailable",
                "finding_count": None,
            }
            _add_diagnostic(scan_run, ScanRun.Diagnostic.DEPENDABOT_UNAVAILABLE)

    if not parsed_sbom.components and any(
        item.kind == Finding.Kind.VULNERABILITY and item.package_name
        for item in normalized_findings
    ):
        warnings.append(
            "The SBOM contains no components despite dependency findings; "
            "resolved versions could not be verified."
        )
        _add_diagnostic(scan_run, ScanRun.Diagnostic.SBOM_EMPTY_WITH_DEPENDENCY_FINDINGS)

    if use_local_databases:
        warnings.append("Local scanner databases were used; their freshness could not be verified.")
        _add_diagnostic(
            scan_run,
            ScanRun.Diagnostic.SCANNER_DATABASE_FRESHNESS_UNVERIFIED,
        )

    if warnings:
        scan_run.status = ScanRun.Status.PARTIAL
        scan_run.warnings = warnings
    else:
        scan_run.status = ScanRun.Status.SUCCEEDED
    scan_run.finished_at = timezone.now()
    scan_run.scanner_version = "; ".join(
        f"{tool}: {version}" for tool, version in sorted(tool_versions.items())
    )[:128]
    scan_run.metadata = {
        **scan_run.metadata,
        "sbom_scanner": "trivy",
        "sbom_exit_code": sbom_result.returncode,
        "finding_count": len(normalized_findings),
        "secret_findings_redacted": True,
        "tool_versions": tool_versions,
        "source_results": source_results,
        "scanner_executions": {
            key: scanner_results[key].execution_metadata(
                version=tool_versions.get(executable),
                diagnostic=diagnostic,
            )
            for key, executable, diagnostic in (
                ("osv_scanner", "osv-scanner", ScanRun.Diagnostic.OSV_UNAVAILABLE),
                ("trivy", "trivy", ScanRun.Diagnostic.TRIVY_UNAVAILABLE),
            )
        },
        "scanner_database_mode": "local_cache" if use_local_databases else "online",
        "scanner_database_freshness": "unverified" if use_local_databases else "not_recorded",
        "local_database_status": local_database_status,
    }
    if config.enable_ruff:
        scan_run.metadata["scanner_executions"]["ruff"] = scanner_results[
            "ruff"
        ].execution_metadata(
            version=tool_versions.get("ruff"),
            diagnostic=ScanRun.Diagnostic.RUFF_UNAVAILABLE,
        )
    if config.enable_semgrep:
        scan_run.metadata["scanner_executions"]["semgrep"] = scanner_results[
            "semgrep"
        ].execution_metadata(
            version=tool_versions.get("semgrep"),
            diagnostic=ScanRun.Diagnostic.SEMGREP_UNAVAILABLE,
        )
    if config.enable_gitleaks:
        scan_run.metadata["scanner_executions"]["gitleaks"] = scanner_results[
            "gitleaks"
        ].execution_metadata(
            version=tool_versions.get("gitleaks"),
            diagnostic=ScanRun.Diagnostic.GITLEAKS_UNAVAILABLE,
        )
    if config.enable_hadolint:
        scan_run.metadata["scanner_executions"]["hadolint"] = scanner_results[
            "hadolint"
        ].execution_metadata(
            version=tool_versions.get("hadolint"),
            diagnostic=ScanRun.Diagnostic.HADOLINT_UNAVAILABLE,
        )
    if config.enable_checkov:
        scan_run.metadata["scanner_executions"]["checkov"] = scanner_results[
            "checkov"
        ].execution_metadata(
            version=tool_versions.get("checkov"),
            diagnostic=ScanRun.Diagnostic.CHECKOV_UNAVAILABLE,
        )
        scan_run.metadata["scanner_executions"]["checkov"]["scope"] = "local_snapshot"

    try:
        with transaction.atomic():
            if (
                repository is not None
                and not Repository.objects.select_for_update()
                .filter(
                    pk=repository.pk,
                    asset_id=scan_run.asset_id,
                    provider=repository.provider,
                    owner=repository.owner,
                    repository_name=repository.repository_name,
                    ref=repository.ref,
                    credential_env=repository.credential_env,
                )
                .exists()
            ):
                scan_run.status = ScanRun.Status.PARTIAL
                scan_run.metadata["repository_source_changed"] = True
                _add_diagnostic(scan_run, ScanRun.Diagnostic.REPOSITORY_SOURCE_CHANGED)
                scan_run.warnings = [
                    *scan_run.warnings,
                    "Repository source changed during the scan; "
                    "results refer to the original source.",
                ]
            scan_run.save(
                update_fields=[
                    "status",
                    "finished_at",
                    "scanner_version",
                    "warnings",
                    "metadata",
                ]
            )
            ingest_sbom(scan_run, "cyclonedx", sbom)
            persist_findings(scan_run, normalized_findings)
    except SBOMValidationError:
        _record_failure(
            scan_run, "Generated SBOM failed validation.", ScanRun.Diagnostic.SBOM_INVALID
        )
    _reevaluate_scan_findings(scan_run)
    return scan_run


def scan_registered_repository(scan_run_id: int) -> ScanRun:
    """Download a configured GitHub snapshot and scan it in a temporary directory."""
    scan_run = _start_scan(
        scan_run_id, kind=Asset.Kind.REPOSITORY, scanner_name="repository-security"
    )
    if scan_run.status != ScanRun.Status.RUNNING:
        return scan_run
    try:
        repository = Repository.objects.get(asset=scan_run.asset)
    except Repository.DoesNotExist:
        _record_failure(
            scan_run,
            "Repository asset has no GitHub source configuration",
            ScanRun.Diagnostic.REPOSITORY_MISSING,
        )
        return scan_run
    if isinstance(scan_run.metadata, dict) and "scheduled_source" in scan_run.metadata:
        from ciclosec.scans.scheduling import repository_snapshot

        if scan_run.metadata["scheduled_source"] != repository_snapshot(repository):
            _record_failure(
                scan_run,
                "Scheduled repository source changed before execution",
                ScanRun.Diagnostic.SCHEDULED_SOURCE_CHANGED,
            )
            return scan_run
    _record_repository_source(scan_run, repository)
    if not _repository_scanners_authorized(scan_run):
        return scan_run
    try:
        token = _workflow_repository_token(scan_run_id)
        if token is None:
            credential_name = settings.CICLOSEC_CONFIG.github.credential_name(
                repository.credential_env
            )
            token = resolve_environment_value(credential_name)
    except GitHubCredentialNotAuthorized:
        _record_failure(
            scan_run,
            "Repository credential variable is not authorized by worker configuration",
            ScanRun.Diagnostic.CREDENTIAL_NOT_AUTHORIZED,
        )
        return scan_run
    except ConfigurationError:
        _record_failure(
            scan_run,
            "Repository credential is unavailable in the worker environment.",
            ScanRun.Diagnostic.CREDENTIAL_MISSING,
        )
        return scan_run
    except ScannerExecutionError:
        _record_failure(
            scan_run,
            "Workflow repository credential is unavailable.",
            ScanRun.Diagnostic.CREDENTIAL_MISSING,
        )
        return scan_run

    root = _create_scan_directory(scan_run, kind="repository")
    if root is None:
        return scan_run
    if not _repository_scanners_authorized(scan_run):
        return scan_run
    try:
        checkout = checkout_github_repository(
            repository.owner,
            repository.repository_name,
            repository.ref,
            token,
            root,
        )
    except ScannerExecutionError as error:
        if isinstance(error, GitHubCheckoutError) and error.stage in {
            "commit_lookup", "archive_request", "archive_download", "archive_extraction",
        }:
            detail: dict[str, str | int] = {"stage": error.stage}
            if type(error.status) is int and 100 <= error.status <= 599:
                detail["http_status"] = error.status
            scan_run.metadata = {**scan_run.metadata, "repository_checkout_failure": detail}
        _record_failure(
            scan_run,
            "Repository checkout failed; check the reference, access, and connection.",
            ScanRun.Diagnostic.REPOSITORY_CHECKOUT_FAILED,
        )
        return scan_run
    scan_run.metadata = {
        **scan_run.metadata,
        "repository_archive_sha256": checkout.archive_sha256,
        "repository_resolved_commit": checkout.resolved_commit,
    }
    scan_run.save(update_fields=["metadata"])
    return _scan_repository_checkout(
        scan_run, checkout.root, repository, credential_token=token
    )


def scan_registered_container_image(scan_run_id: int) -> ScanRun:
    """Scan an allowlisted image already present in the local Docker daemon."""
    scan_run = _start_scan(
        scan_run_id, kind=Asset.Kind.CONTAINER_IMAGE, scanner_name="container-image-security"
    )
    if scan_run.status != ScanRun.Status.RUNNING:
        return scan_run

    docker_config = get_effective_config().docker
    if not docker_config.enabled or not docker_config.allow_local_daemon:
        _record_failure(
            scan_run,
            "Local Docker image scanning is disabled by configuration",
            ScanRun.Diagnostic.IMAGE_SCANNING_DISABLED,
        )
        return scan_run
    try:
        container_image = ContainerImage.objects.get(asset=scan_run.asset)
    except ContainerImage.DoesNotExist:
        _record_failure(
            scan_run,
            "Container image has no configured image reference",
            ScanRun.Diagnostic.IMAGE_SOURCE_MISSING,
        )
        return scan_run
    if isinstance(scan_run.metadata, dict) and "scheduled_source" in scan_run.metadata:
        from ciclosec.scans.scheduling import image_snapshot

        if scan_run.metadata["scheduled_source"] != image_snapshot(container_image):
            _record_failure(
                scan_run,
                "Scheduled image source changed before execution",
                ScanRun.Diagnostic.SCHEDULED_SOURCE_CHANGED,
            )
            return scan_run
    allowed_references = {image.reference for image in docker_config.images}
    if container_image.image_reference not in allowed_references:
        _record_failure(
            scan_run,
            "Container image reference is not allowlisted",
            ScanRun.Diagnostic.IMAGE_NOT_ALLOWLISTED,
        )
        return scan_run

    timeout_seconds = get_effective_config().scanning.execution.timeout_seconds
    try:
        scan_root = _create_scan_directory(scan_run, kind="image")
        if scan_root is None:
            return scan_run
        if not _image_scanning_authorized(scan_run):
            return scan_run
        image_id = resolve_local_docker_image(
            container_image.image_reference,
            scan_root,
            timeout_seconds=timeout_seconds,
        )
        cache_dir = scan_root / "trivy-cache"
        if not _image_scanning_authorized(scan_run):
            return scan_run
        sbom_result, sbom = run_trivy_image_sbom(
            image_id,
            scan_root,
            cache_dir,
            timeout_seconds=timeout_seconds,
        )

        warnings: list[str] = []
        if not _image_scanning_authorized(scan_run):
            return scan_run
        image_result = execute_finding_scanner(
            lambda: run_trivy_image_findings(
                image_id,
                scan_root,
                cache_dir,
                timeout_seconds=timeout_seconds,
            )
        )
        normalized_findings = image_result.findings
        if normalized_findings is None:
            normalized_findings = ()
            warnings.append("Trivy image findings unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.IMAGE_FINDINGS_UNAVAILABLE)

        tool_versions: dict[str, str] = {}
        if not _image_scanning_authorized(scan_run):
            return scan_run
        try:
            tool_versions["trivy"] = scanner_version(
                "trivy",
                scan_root,
                timeout_seconds=timeout_seconds,
            )
        except ScannerExecutionError:
            warnings.append("Trivy version unavailable.")
            _add_diagnostic(scan_run, ScanRun.Diagnostic.TRIVY_VERSION_UNAVAILABLE)
    except (ScannerExecutionError, SBOMValidationError):
        _record_failure(
            scan_run,
            "Required local image SBOM scan failed; check Docker and the local scanner.",
            ScanRun.Diagnostic.IMAGE_SBOM_FAILED,
        )
        return scan_run

    scan_run.status = ScanRun.Status.PARTIAL if warnings else ScanRun.Status.SUCCEEDED
    scan_run.finished_at = timezone.now()
    scan_run.scanner_version = "; ".join(
        f"{tool}: {version}" for tool, version in sorted(tool_versions.items())
    )[:128]
    scan_run.warnings = warnings
    scan_run.metadata = {
        **scan_run.metadata,
        "image_reference": container_image.image_reference,
        "image_source_revision": container_image.source_revision,
        "image_digest": image_id,
        "image_source": "docker",
        "sbom_scanner": "trivy",
        "sbom_exit_code": sbom_result.returncode,
        "finding_count": len(normalized_findings),
        "secret_findings_redacted": True,
        "tool_versions": tool_versions,
        "source_results": {"trivy": image_result.source_result()},
        "scanner_executions": {
            "trivy": image_result.execution_metadata(
                version=tool_versions.get("trivy"),
                diagnostic=ScanRun.Diagnostic.IMAGE_FINDINGS_UNAVAILABLE,
            )
        },
    }

    try:
        with transaction.atomic():
            scan_run.save(
                update_fields=[
                    "status",
                    "finished_at",
                    "scanner_version",
                    "warnings",
                    "metadata",
                ]
            )
            ingest_sbom(scan_run, "cyclonedx", sbom)
            persist_findings(scan_run, normalized_findings)
            updated = ContainerImage.objects.filter(
                pk=container_image.pk,
                asset_id=scan_run.asset_id,
                image_reference=container_image.image_reference,
                source_revision=container_image.source_revision,
            ).update(resolved_digest=image_id, digest_resolved_at=scan_run.finished_at)
            if not updated:
                scan_run.status = ScanRun.Status.PARTIAL
                _add_diagnostic(scan_run, ScanRun.Diagnostic.IMAGE_SOURCE_CHANGED)
                scan_run.warnings = [
                    *scan_run.warnings,
                    "Image source changed during the scan; its digest was not updated.",
                ]
                scan_run.save(update_fields=["status", "warnings", "metadata"])
    except SBOMValidationError:
        _record_failure(
            scan_run,
            "Generated image SBOM failed validation.",
            ScanRun.Diagnostic.SBOM_INVALID,
        )
    _reevaluate_scan_findings(scan_run)
    return scan_run
