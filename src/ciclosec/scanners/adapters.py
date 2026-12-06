"""Trivy and OSV-Scanner invocations and normalized output parsing."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ciclosec.scanners.process import ProcessResult, ScannerExecutionError, run_process

DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
SCANNER_EXIT_CODES = frozenset({0, 1})
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
IMAGE_ID_PATTERN = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
SEMGREP_RULES = frozenset({"python-subprocess-shell", "javascript-eval", "go-shell-command"})
SEMGREP_SUFFIXES = frozenset({".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go"})


@dataclass(frozen=True)
class NormalizedFinding:
    """Redacted, normalized scanner finding."""

    source: str
    kind: str
    fingerprint: str
    external_id: str
    package_name: str
    package_version: str
    severity: str
    title: str
    affected_range: str
    fixed_version: str
    source_path: str
    line_number: int | None
    evidence: dict[str, Any]
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanOutput:
    """All scanner outputs needed to persist one source scan."""

    sbom: dict[str, Any]
    findings: tuple[NormalizedFinding, ...]
    tool_versions: dict[str, str]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class FindingScanResult:
    """Normalized results and safe execution metadata for one scanner invocation."""

    findings: tuple[NormalizedFinding, ...] | None
    duration_ms: int

    def source_result(self) -> dict[str, int | str | None]:
        return {
            "status": "available" if self.findings is not None else "unavailable",
            "finding_count": len(self.findings) if self.findings is not None else None,
        }

    def execution_metadata(
        self, *, version: str | None, diagnostic: str
    ) -> dict[str, int | str | None]:
        return {
            **self.source_result(),
            "duration_ms": self.duration_ms,
            "version": version,
            "diagnostic": diagnostic if self.findings is None else None,
        }


def execute_finding_scanner(
    scanner: Callable[[], tuple[ProcessResult, tuple[NormalizedFinding, ...]]],
) -> FindingScanResult:
    """Run an existing bounded scanner without retaining raw output or exception text."""
    started = time.monotonic()
    try:
        _, findings = scanner()
    except ScannerExecutionError:
        findings = None
    duration_ms = max(0, round((time.monotonic() - started) * 1000))
    return FindingScanResult(findings=findings, duration_ms=duration_ms)


def _decode_json(payload: bytes, *, scanner: str) -> dict[str, Any]:
    try:
        result = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScannerExecutionError(f"{scanner} returned invalid JSON") from None
    if not isinstance(result, dict):
        raise ScannerExecutionError(f"{scanner} returned an invalid JSON document")
    return result


def _text(value: object, *, limit: int = 1024) -> str:
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", "")[:limit]


def _relative_path(value: object, root: Path) -> str:
    path_text = _text(value, limit=4096)
    if not path_text:
        return ""
    path = Path(path_text)
    try:
        resolved = (root / path).resolve() if not path.is_absolute() else path.resolve()
        return resolved.relative_to(root.resolve()).as_posix()[:2048]
    except (OSError, ValueError):
        return ""


def _safe_line(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _severity(value: object) -> str:
    candidate = _text(value, limit=24).upper()
    return candidate if candidate in SEVERITIES else "UNKNOWN"


def _fingerprint(
    source: str,
    kind: str,
    external_id: str,
    package_name: str,
    package_version: str,
    source_path: str,
    line_number: int | None,
) -> str:
    identity = "\0".join(
        [
            source,
            kind,
            external_id,
            package_name,
            package_version,
            source_path,
            str(line_number or ""),
        ]
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _affected_ranges(vulnerability: Mapping[str, Any]) -> str:
    ranges: list[str] = []
    affected = vulnerability.get("affected", [])
    if not isinstance(affected, list):
        return ""
    for package in affected:
        if not isinstance(package, dict):
            continue
        ecosystem = (
            _text(package.get("package", {}).get("ecosystem"), limit=128)
            if isinstance(package.get("package"), dict)
            else ""
        )
        versions = package.get("versions", [])
        if isinstance(versions, list):
            for version in versions:
                text = _text(version, limit=256)
                if text:
                    ranges.append(f"{ecosystem}: {text}" if ecosystem else text)
        package_ranges = package.get("ranges", [])
        if not isinstance(package_ranges, list):
            continue
        for affected_range in package_ranges:
            if not isinstance(affected_range, dict):
                continue
            range_type = _text(affected_range.get("type"), limit=32)
            events = affected_range.get("events", [])
            if not isinstance(events, list):
                continue
            for event in events:
                if not isinstance(event, dict):
                    continue
                for event_name in ("introduced", "fixed", "last_affected", "limit"):
                    version = _text(event.get(event_name), limit=128)
                    if version:
                        prefix = f"{range_type} " if range_type else ""
                        ranges.append(f"{ecosystem}: {prefix}{event_name} {version}".strip())
    return "; ".join(dict.fromkeys(ranges))[:4096]


def _fixed_version(vulnerability: Mapping[str, Any]) -> str:
    affected = vulnerability.get("affected", [])
    if not isinstance(affected, list):
        return ""
    for package in affected:
        if not isinstance(package, dict):
            continue
        ranges = package.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for affected_range in ranges:
            if not isinstance(affected_range, dict):
                continue
            events = affected_range.get("events", [])
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    return _text(event["fixed"], limit=512)
    return ""


def parse_osv_output(payload: bytes, root: Path) -> tuple[NormalizedFinding, ...]:
    """Parse OSV-Scanner JSON without persisting advisory or source-code dumps."""
    document = _decode_json(payload, scanner="OSV-Scanner")
    results = document.get("results", [])
    if not isinstance(results, list):
        raise ScannerExecutionError("OSV-Scanner result list is invalid")
    findings: dict[str, NormalizedFinding] = {}
    for result in results:
        if not isinstance(result, dict):
            raise ScannerExecutionError("OSV-Scanner returned an invalid source result")
        source_data = result.get("source", {})
        source_path = _relative_path(
            source_data.get("path") if isinstance(source_data, dict) else "",
            root,
        )
        packages = result.get("packages", [])
        if not isinstance(packages, list):
            raise ScannerExecutionError("OSV-Scanner returned an invalid package list")
        for package_entry in packages:
            if not isinstance(package_entry, dict):
                raise ScannerExecutionError("OSV-Scanner returned an invalid package record")
            package = package_entry.get("package", {})
            if not isinstance(package, dict):
                raise ScannerExecutionError("OSV-Scanner returned an invalid package identity")
            package_name = _text(package.get("name"), limit=512)
            package_version = _text(package.get("version"), limit=512)
            ecosystem = _text(package.get("ecosystem"), limit=128)
            vulnerabilities = package_entry.get("vulnerabilities", [])
            if not isinstance(vulnerabilities, list):
                raise ScannerExecutionError("OSV-Scanner returned an invalid vulnerability list")
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    raise ScannerExecutionError("OSV-Scanner returned an invalid vulnerability")
                external_id = _text(vulnerability.get("id"), limit=255)
                if not external_id:
                    raise ScannerExecutionError("OSV-Scanner finding has no vulnerability ID")
                aliases_value = vulnerability.get("aliases", [])
                if not isinstance(aliases_value, list):
                    aliases_value = []
                aliases = tuple(
                    dict.fromkeys(
                        alias[:255]
                        for alias in aliases_value
                        if isinstance(alias, str) and alias and len(alias) <= 255
                    )
                )
                summary = _text(vulnerability.get("summary"), limit=1024)
                details = _text(vulnerability.get("details"), limit=2048)
                fixed_version = _fixed_version(vulnerability)
                fingerprint = _fingerprint(
                    "osv_scanner",
                    "vulnerability",
                    external_id,
                    package_name,
                    package_version,
                    source_path,
                    None,
                )
                findings[fingerprint] = NormalizedFinding(
                    source="osv_scanner",
                    kind="vulnerability",
                    fingerprint=fingerprint,
                    external_id=external_id,
                    package_name=package_name,
                    package_version=package_version,
                    severity="UNKNOWN",
                    title=summary or external_id,
                    affected_range=_affected_ranges(vulnerability),
                    fixed_version=fixed_version,
                    source_path=source_path,
                    line_number=None,
                    evidence={
                        "ecosystem": ecosystem,
                        "source_type": _text(
                            source_data.get("type") if isinstance(source_data, dict) else "",
                            limit=32,
                        ),
                        "details": details,
                    },
                    aliases=aliases,
                )
    return tuple(findings.values())


def parse_trivy_output(payload: bytes, root: Path) -> tuple[NormalizedFinding, ...]:
    """Parse Trivy vulnerability and secret output while dropping all matched text."""
    document = _decode_json(payload, scanner="Trivy")
    results = document.get("Results", [])
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ScannerExecutionError("Trivy result list is invalid")
    findings: dict[str, NormalizedFinding] = {}
    for result in results:
        if not isinstance(result, dict):
            raise ScannerExecutionError("Trivy returned an invalid target result")
        source_path = _relative_path(result.get("Target"), root)
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            raise ScannerExecutionError("Trivy returned an invalid vulnerability list")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ScannerExecutionError("Trivy returned an invalid vulnerability")
            external_id = _text(vulnerability.get("VulnerabilityID"), limit=255)
            if not external_id:
                raise ScannerExecutionError("Trivy finding has no vulnerability ID")
            package_name = _text(vulnerability.get("PkgName"), limit=512)
            package_version = _text(vulnerability.get("InstalledVersion"), limit=512)
            fixed_version = _text(vulnerability.get("FixedVersion"), limit=512)
            title = _text(vulnerability.get("Title"), limit=1024) or external_id
            purl_data = vulnerability.get("PkgIdentifier", {})
            purl = _text(purl_data.get("PURL"), limit=2048) if isinstance(purl_data, dict) else ""
            fingerprint = _fingerprint(
                "trivy",
                "vulnerability",
                external_id,
                package_name,
                package_version,
                source_path,
                None,
            )
            findings[fingerprint] = NormalizedFinding(
                source="trivy",
                kind="vulnerability",
                fingerprint=fingerprint,
                external_id=external_id,
                package_name=package_name,
                package_version=package_version,
                severity=_severity(vulnerability.get("Severity")),
                title=title,
                affected_range="",
                fixed_version=fixed_version,
                source_path=source_path,
                line_number=None,
                evidence={"package_url": purl},
            )

        secrets = result.get("Secrets")
        if secrets is None:
            secrets = []
        if not isinstance(secrets, list):
            raise ScannerExecutionError("Trivy returned an invalid secret finding list")
        for secret in secrets:
            if not isinstance(secret, dict):
                raise ScannerExecutionError("Trivy returned an invalid secret finding")
            rule_id = _text(secret.get("RuleID"), limit=255)
            title = _text(secret.get("Title"), limit=1024) or rule_id
            line_number = _safe_line(secret.get("StartLine"))
            fingerprint = _fingerprint(
                "trivy",
                "secret",
                rule_id,
                "",
                "",
                source_path,
                line_number,
            )
            findings[fingerprint] = NormalizedFinding(
                source="trivy",
                kind="secret",
                fingerprint=fingerprint,
                external_id=rule_id,
                package_name="",
                package_version="",
                severity=_severity(secret.get("Severity")),
                title=title,
                affected_range="",
                fixed_version="",
                source_path=source_path,
                line_number=line_number,
                evidence={"rule_id": rule_id},
            )
    return tuple(findings.values())


def parse_ruff_output(payload: bytes, root: Path) -> tuple[NormalizedFinding, ...]:
    """Keep only fixed rule IDs and locations, never code or tool messages."""
    try:
        results = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScannerExecutionError("Ruff returned invalid JSON") from None
    if not isinstance(results, list):
        raise ScannerExecutionError("Ruff returned an invalid result list")
    findings: dict[str, NormalizedFinding] = {}
    for result in results:
        if not isinstance(result, dict):
            raise ScannerExecutionError("Ruff returned an invalid finding")
        code = result.get("code")
        location = result.get("location")
        source_path = _relative_path(result.get("filename"), root)
        line = _safe_line(location.get("row")) if isinstance(location, dict) else None
        if (
            not isinstance(code, str)
            or re.fullmatch(r"(?:[A-Z][A-Z0-9]{0,15}|invalid-syntax)", code) is None
            or not source_path
            or line is None
        ):
            raise ScannerExecutionError("Ruff returned an invalid finding location or rule")
        fingerprint = _fingerprint("ruff", "code_quality", code, "", "", source_path, line)
        findings[fingerprint] = NormalizedFinding(
            source="ruff",
            kind="code_quality",
            fingerprint=fingerprint,
            external_id=code,
            package_name="",
            package_version="",
            severity="UNKNOWN",
            title=f"Ruff {code}",
            affected_range="",
            fixed_version="",
            source_path=source_path,
            line_number=line,
            evidence={"rule_id": code},
        )
    return tuple(findings.values())


def run_ruff(
    root: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Check Python files using fixed local rules without applying changes."""
    resolved_root = root.resolve()
    result = run_process(
        [
            "ruff",
            "check",
            "--isolated",
            "--no-cache",
            "--no-fix",
            "--no-respect-gitignore",
            "--select",
            "E4,E7,E9,F",
            "--output-format",
            "json",
            str(resolved_root),
        ],
        cwd=resolved_root,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        allowed_exit_codes=SCANNER_EXIT_CODES,
    )
    return result, parse_ruff_output(result.stdout, resolved_root)


def parse_semgrep_output(
    payload: bytes, root: Path, *, expected_paths: set[str] | None = None
) -> tuple[NormalizedFinding, ...]:
    """Keep only trusted rule IDs and locations from a complete local scan."""
    document = _decode_json(payload, scanner="Semgrep")
    results = document.get("results")
    errors = document.get("errors")
    if not isinstance(results, list) or not isinstance(errors, list) or errors:
        raise ScannerExecutionError("Semgrep returned an incomplete or invalid scan")
    if expected_paths is not None:
        paths = document.get("paths")
        scanned = paths.get("scanned") if isinstance(paths, dict) else None
        if not isinstance(scanned, list) or any(not isinstance(path, str) for path in scanned):
            raise ScannerExecutionError("Semgrep returned invalid coverage information")
        scanned_paths = {_relative_path(path, root) for path in scanned}
        if "" in scanned_paths or not expected_paths.issubset(scanned_paths):
            raise ScannerExecutionError("Semgrep skipped a supported target")
    findings: dict[str, NormalizedFinding] = {}
    for result in results:
        if not isinstance(result, dict):
            raise ScannerExecutionError("Semgrep returned an invalid finding")
        code = result.get("check_id")
        start = result.get("start")
        line = _safe_line(start.get("line")) if isinstance(start, dict) else None
        source_path = _relative_path(result.get("path"), root)
        if (
            not isinstance(code, str)
            or code not in SEMGREP_RULES
            or not source_path
            or line is None
        ):
            raise ScannerExecutionError("Semgrep returned an invalid finding location or rule")
        fingerprint = _fingerprint("semgrep", "code_security", code, "", "", source_path, line)
        findings[fingerprint] = NormalizedFinding(
            source="semgrep",
            kind="code_security",
            fingerprint=fingerprint,
            external_id=code,
            package_name="",
            package_version="",
            severity="MEDIUM",
            title=f"Semgrep {code}",
            affected_range="",
            fixed_version="",
            source_path=source_path,
            line_number=line,
            evidence={"rule_id": code},
        )
    return tuple(findings.values())


def _semgrep_environment(directory: str) -> dict[str, str]:
    return {
        "HOME": directory,
        "USERPROFILE": directory,
        "XDG_CACHE_HOME": directory,
        "XDG_CONFIG_HOME": directory,
        "SEMGREP_SETTINGS_FILE": str(Path(directory) / "settings.yml"),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "false",
        "OTEL_SDK_DISABLED": "true",
    }


def run_semgrep(
    root: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Run only bundled rules, without credentials, metrics or remote rules."""
    if sys.platform != "linux":
        raise ScannerExecutionError("Semgrep is supported only on Linux")
    resolved_root = root.resolve()
    rules = Path(__file__).resolve().parent / "rules" / "semgrep.yaml"
    if not rules.is_file():
        raise ScannerExecutionError("Bundled Semgrep rules are unavailable")
    expected_paths: set[str] = set()

    def traversal_error(error: OSError) -> None:
        raise error

    try:
        for directory, subdirectories, filenames in os.walk(
            resolved_root, followlinks=False, onerror=traversal_error
        ):
            for name in subdirectories:
                if (Path(directory) / name).is_symlink():
                    raise ScannerExecutionError("Semgrep target contains a symbolic link")
            for name in filenames:
                path = Path(directory) / name
                if path.suffix.casefold() in SEMGREP_SUFFIXES:
                    if path.is_symlink():
                        raise ScannerExecutionError("Semgrep target is a symbolic link")
                    expected_paths.add(path.relative_to(resolved_root).as_posix())
    except OSError:
        raise ScannerExecutionError("Semgrep target discovery failed") from None
    with tempfile.TemporaryDirectory(prefix="ciclosec-semgrep-") as directory:
        result = run_process(
            [
                "semgrep",
                "scan",
                "--config",
                str(rules),
                "--json",
                "--metrics=off",
                "--disable-version-check",
                "--no-rewrite-rule-ids",
                "--jobs=1",
                "--max-target-bytes",
                "5242880",
                "--no-git-ignore",
                "--disable-nosem",
                "--no-secrets-validation",
                str(resolved_root),
            ],
            cwd=resolved_root,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            environment=_semgrep_environment(directory),
        )
    return result, parse_semgrep_output(result.stdout, resolved_root, expected_paths=expected_paths)


def semgrep_version(root: Path, *, timeout_seconds: int) -> str:
    with tempfile.TemporaryDirectory(prefix="ciclosec-semgrep-") as directory:
        return scanner_version(
            "semgrep",
            root,
            timeout_seconds=timeout_seconds,
            environment=_semgrep_environment(directory),
        )


def parse_gitleaks_output(payload: bytes, root: Path) -> tuple[NormalizedFinding, ...]:
    """Keep only the trusted generic rule and location, never matched text."""
    try:
        results = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScannerExecutionError("Gitleaks returned invalid JSON") from None
    if not isinstance(results, list):
        raise ScannerExecutionError("Gitleaks returned an invalid result list")
    findings: dict[str, NormalizedFinding] = {}
    for item in results:
        if not isinstance(item, dict):
            raise ScannerExecutionError("Gitleaks returned an invalid finding")
        code = item.get("RuleID")
        line = _safe_line(item.get("StartLine"))
        source_path = _relative_path(item.get("File"), root)
        if code != "generic-api-key" or line is None or not source_path:
            raise ScannerExecutionError("Gitleaks returned an invalid finding location or rule")
        fingerprint = _fingerprint("gitleaks", "secret", code, "", "", source_path, line)
        findings[fingerprint] = NormalizedFinding(
            source="gitleaks",
            kind="secret",
            fingerprint=fingerprint,
            external_id=code,
            package_name="",
            package_version="",
            severity="UNKNOWN",
            title="Potential generic secret",
            affected_range="",
            fixed_version="",
            source_path=source_path,
            line_number=line,
            evidence={"rule_id": code},
        )
    return tuple(findings.values())


def run_gitleaks(
    root: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Scan a snapshot with the bundled generic rule, without source configuration."""
    resolved_root = root.resolve()
    try:
        with tempfile.TemporaryDirectory(prefix="ciclosec-gitleaks-") as directory:
            config = Path(directory) / "config.toml"
            config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
            result = run_process(
                [
                    "gitleaks",
                    "dir",
                    "--config",
                    str(config),
                    "--gitleaks-ignore-path",
                    directory,
                    "--ignore-gitleaks-allow",
                    "--enable-rule",
                    "generic-api-key",
                    "--redact",
                    "--no-banner",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                    "--exit-code",
                    "1",
                    str(resolved_root),
                ],
                cwd=resolved_root,
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                allowed_exit_codes=SCANNER_EXIT_CODES,
                environment={"HOME": directory, "USERPROFILE": directory},
            )
    except OSError:
        raise ScannerExecutionError("Gitleaks temporary configuration unavailable") from None
    if b"WRN skipping " in result.stderr:
        raise ScannerExecutionError("Gitleaks skipped a target during the scan")
    return result, parse_gitleaks_output(result.stdout, resolved_root)


def parse_hadolint_output(
    payload: bytes, root: Path, targets: set[str]
) -> tuple[NormalizedFinding, ...]:
    """Keep only rule IDs and locations from the requested Dockerfiles."""
    try:
        results = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScannerExecutionError("Hadolint returned invalid JSON") from None
    if not isinstance(results, list):
        raise ScannerExecutionError("Hadolint returned an invalid result list")
    findings: dict[str, NormalizedFinding] = {}
    for item in results:
        if not isinstance(item, dict):
            raise ScannerExecutionError("Hadolint returned an invalid finding")
        code = item.get("code")
        line = _safe_line(item.get("line"))
        source_path = _relative_path(item.get("file"), root)
        if (
            not isinstance(code, str)
            or re.fullmatch(r"(?:DL|SC)[0-9]{4,5}", code) is None
            or line is None
            or source_path not in targets
        ):
            raise ScannerExecutionError("Hadolint returned an invalid finding location or rule")
        fingerprint = _fingerprint("hadolint", "code_quality", code, "", "", source_path, line)
        findings[fingerprint] = NormalizedFinding(
            source="hadolint",
            kind="code_quality",
            fingerprint=fingerprint,
            external_id=code,
            package_name="",
            package_version="",
            severity="UNKNOWN",
            title=f"Hadolint {code}",
            affected_range="",
            fixed_version="",
            source_path=source_path,
            line_number=line,
            evidence={"rule_id": code},
        )
    return tuple(findings.values())


def run_hadolint(
    root: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Lint bounded Dockerfile targets without repository configuration or builds."""
    resolved_root = root.resolve()
    targets: list[Path] = []

    def traversal_error(error: OSError) -> None:
        raise error

    try:
        for directory, _, filenames in os.walk(
            resolved_root, followlinks=False, onerror=traversal_error
        ):
            for name in filenames:
                lower = name.casefold()
                if (
                    lower == "dockerfile"
                    or lower.startswith("dockerfile.")
                    or lower.endswith(".dockerfile")
                ):
                    path = Path(directory) / name
                    if path.is_symlink():
                        raise ScannerExecutionError("Hadolint target is a symbolic link")
                    targets.append(path)
                    if len(targets) > 500:
                        raise ScannerExecutionError("Hadolint target limit exceeded")
        if not targets:
            result = run_process(
                ["hadolint", "--version"],
                cwd=resolved_root,
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
            )
            return result, ()
        with tempfile.TemporaryDirectory(prefix="ciclosec-hadolint-") as directory:
            config = Path(directory) / "config.yaml"
            config.write_text("{}\n", encoding="utf-8")
            result = run_process(
                [
                    "hadolint",
                    "--config",
                    str(config),
                    "--format",
                    "json",
                    "--disable-ignore-pragma",
                    "--",
                    *(str(path) for path in sorted(targets)),
                ],
                cwd=resolved_root,
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                allowed_exit_codes=SCANNER_EXIT_CODES,
                environment={"HOME": directory, "USERPROFILE": directory},
            )
    except OSError:
        raise ScannerExecutionError("Hadolint target discovery or configuration failed") from None
    target_paths = {path.relative_to(resolved_root).as_posix() for path in targets}
    return result, parse_hadolint_output(result.stdout, resolved_root, target_paths)


def _normalize_image_id(value: object) -> str:
    image_id = _text(value, limit=128)
    match = IMAGE_ID_PATTERN.fullmatch(image_id)
    if match is None:
        raise ScannerExecutionError("Docker returned an invalid local image ID")
    return f"sha256:{match.group(1).lower()}"


def validate_local_image_reference(image_reference: str) -> None:
    """Reject references that cannot safely be passed to Docker."""
    if (
        not image_reference
        or image_reference.startswith("-")
        or any(character.isspace() or ord(character) < 32 for character in image_reference)
    ):
        raise ScannerExecutionError("Docker image reference is invalid")


def resolve_local_docker_image(
    image_reference: str,
    root: Path,
    *,
    timeout_seconds: int,
) -> str:
    """Resolve a local Docker reference to its immutable image config digest."""
    validate_local_image_reference(image_reference)
    result = run_process(
        [
            "docker",
            "image",
            "inspect",
            "--format",
            "{{.Id}}",
            image_reference,
        ],
        cwd=root.resolve(),
        timeout_seconds=timeout_seconds,
        max_output_bytes=1024,
    )
    try:
        output = result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ScannerExecutionError("Docker returned an invalid local image ID") from None
    return _normalize_image_id(output)


def parse_trivy_image_output(
    payload: bytes,
    root: Path,
    expected_image_id: str,
) -> tuple[NormalizedFinding, ...]:
    """Parse Trivy findings only when its report identifies the resolved image."""
    document = _decode_json(payload, scanner="Trivy image scan")
    metadata = document.get("Metadata")
    if not isinstance(metadata, dict):
        raise ScannerExecutionError("Trivy image result has no image metadata")
    actual_image_id = _normalize_image_id(metadata.get("ImageID"))
    if actual_image_id != _normalize_image_id(expected_image_id):
        raise ScannerExecutionError("Trivy scanned a different image than the resolved local image")
    return parse_trivy_output(payload, root)


def run_trivy_image_sbom(
    image_id: str,
    root: Path,
    cache_dir: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, dict[str, Any]]:
    """Generate a CycloneDX SBOM from an image available in the local Docker daemon."""
    resolved_image_id = _normalize_image_id(image_id)
    result = run_process(
        [
            "trivy",
            "image",
            "--image-src",
            "docker",
            "--cache-dir",
            str(cache_dir.resolve()),
            "--format",
            "cyclonedx",
            resolved_image_id,
        ],
        cwd=root.resolve(),
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        allowed_exit_codes=SCANNER_EXIT_CODES,
    )
    return result, _decode_json(result.stdout, scanner="Trivy image SBOM")


def run_trivy_image_findings(
    image_id: str,
    root: Path,
    cache_dir: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Scan only the local Docker source and verify the resulting image identity."""
    resolved_image_id = _normalize_image_id(image_id)
    result = run_process(
        [
            "trivy",
            "image",
            "--image-src",
            "docker",
            "--cache-dir",
            str(cache_dir.resolve()),
            "--format",
            "json",
            "--scanners",
            "vuln,secret",
            resolved_image_id,
        ],
        cwd=root.resolve(),
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        allowed_exit_codes=SCANNER_EXIT_CODES,
    )
    return result, parse_trivy_image_output(result.stdout, root.resolve(), resolved_image_id)


def run_osv_scanner(
    root: Path,
    *,
    timeout_seconds: int,
    offline: bool = False,
    cache_directory: str | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Run OSV-Scanner in read-only source scan mode."""
    resolved_root = root.resolve()
    arguments = ["osv-scanner", "scan", "source"]
    if offline:
        arguments.append("--offline")
    arguments.extend(
        [
            "--recursive",
            "--format",
            "json",
            str(resolved_root),
        ]
    )
    result = run_process(
        arguments,
        cwd=resolved_root,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        allowed_exit_codes=SCANNER_EXIT_CODES,
        environment=(
            {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache_directory)}
            if offline and cache_directory
            else None
        ),
    )
    return result, parse_osv_output(result.stdout, resolved_root)


def run_trivy_sbom(
    root: Path,
    *,
    timeout_seconds: int,
    offline: bool = False,
    cache_directory: str | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, dict[str, Any]]:
    """Generate a CycloneDX SBOM from a local filesystem target."""
    resolved_root = root.resolve()
    arguments = ["trivy", "fs", "--format", "cyclonedx", "--include-dev-deps"]
    if offline:
        arguments.extend(_trivy_local_database_flags())
        if cache_directory:
            arguments.extend(["--cache-dir", str(cache_directory)])
    arguments.append(str(resolved_root))
    result = run_process(
        arguments,
        cwd=resolved_root,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        allowed_exit_codes=SCANNER_EXIT_CODES,
    )
    return result, _decode_json(result.stdout, scanner="Trivy SBOM")


def run_trivy_findings(
    root: Path,
    *,
    timeout_seconds: int,
    offline: bool = False,
    cache_directory: str | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Run Trivy vulnerability and secret scanners on a local checkout."""
    resolved_root = root.resolve()
    arguments = ["trivy", "fs", "--format", "json", "--scanners", "vuln,secret"]
    if offline:
        arguments.extend(_trivy_local_database_flags())
        if cache_directory:
            arguments.extend(["--cache-dir", str(cache_directory)])
    arguments.append(str(resolved_root))
    result = run_process(
        arguments,
        cwd=resolved_root,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        allowed_exit_codes=SCANNER_EXIT_CODES,
    )
    return result, parse_trivy_output(result.stdout, resolved_root)


def _trivy_local_database_flags() -> list[str]:
    return [
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--skip-version-check",
        "--disable-telemetry",
    ]


def inspect_local_scanner_databases(
    *,
    osv_cache_directory: str | None,
    trivy_cache_directory: str | None,
) -> dict[str, dict[str, object]]:
    """Report preloaded local database presence without downloading or updating."""
    result: dict[str, dict[str, object]] = {}

    if osv_cache_directory:
        cache = Path(osv_cache_directory).expanduser()
        osv_db = cache / "osv-scalibr"
        zip_count = (
            sum(1 for path in osv_db.rglob("*.zip") if path.is_file()) if osv_db.is_dir() else 0
        )
        result["osv_scanner"] = {
            "configured": True,
            "available": zip_count > 0,
            "cache_directory": str(cache),
            "ecosystem_archive_count": zip_count,
        }
    else:
        result["osv_scanner"] = {
            "configured": False,
            "available": False,
            "cache_directory": None,
            "ecosystem_archive_count": 0,
        }

    if trivy_cache_directory:
        cache = Path(trivy_cache_directory).expanduser()
        trivy_db = cache / "db" / "trivy.db"
        java_db = cache / "java-db" / "trivy-java.db"
        result["trivy"] = {
            "configured": True,
            "available": trivy_db.is_file(),
            "cache_directory": str(cache),
            "vulnerability_db": trivy_db.is_file(),
            "java_db": java_db.is_file(),
        }
    else:
        result["trivy"] = {
            "configured": False,
            "available": False,
            "cache_directory": None,
            "vulnerability_db": False,
            "java_db": False,
        }

    return result


def scanner_version(
    executable: str,
    root: Path,
    *,
    timeout_seconds: int,
    max_output_bytes: int = 4096,
    environment: Mapping[str, str] | None = None,
) -> str:
    """Read one scanner version line without inheriting application secrets."""
    result = run_process(
        [executable, "--version"],
        cwd=root.resolve(),
        timeout_seconds=min(timeout_seconds, 30),
        max_output_bytes=max_output_bytes,
        environment=environment,
    )
    try:
        output = result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ScannerExecutionError(f"{executable} returned an invalid version response") from None
    version = next((line.strip() for line in output.splitlines() if line.strip()), "")
    if not version:
        raise ScannerExecutionError(f"{executable} returned an empty version")
    return version[:255]
