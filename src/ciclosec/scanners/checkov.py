"""Offline Checkov execution in an isolated, disposable Docker container."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
import uuid
from pathlib import Path, PurePosixPath

from ciclosec.scanners.adapters import (
    DEFAULT_MAX_OUTPUT_BYTES,
    NormalizedFinding,
    _fingerprint,
    _safe_line,
)
from ciclosec.scanners.github import MAX_ARCHIVE_EXPANDED_BYTES, MAX_ARCHIVE_MEMBERS
from ciclosec.scanners.process import ProcessResult, ScannerExecutionError, run_process

CHECKOV_VERSION = "3.4.14"
CHECKOV_IMAGE = "ciclosec-checkov:3.4.14-offline-v1"
CHECKOV_PROFILE = "offline-3.4.14-v1"
CHECKOV_SCOPE_WARNING = (
    "Checkov scanned only the local snapshot; external module coverage is not verified."
)
CONTAINER_ROOT = PurePosixPath("/ciclosec-repository")
logger = logging.getLogger(__name__)


def parse_checkov_output(payload: bytes, root: Path) -> tuple[NormalizedFinding, ...]:
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScannerExecutionError("Checkov returned invalid JSON") from None
    reports = document if isinstance(document, list) else [document]
    if not reports:
        raise ScannerExecutionError("Checkov returned an invalid report")
    findings: dict[str, NormalizedFinding] = {}
    for report in reports:
        if not isinstance(report, dict):
            raise ScannerExecutionError("Checkov returned an invalid report")
        summary = report.get("summary", report)
        if not isinstance(summary, dict) or (
            summary.get("checkov_version") != CHECKOV_VERSION
            or summary.get("parsing_errors") != 0
            or summary.get("skipped") != 0
        ):
            raise ScannerExecutionError("Checkov returned an incomplete report")
        failed = summary.get("failed")
        if not isinstance(failed, int) or isinstance(failed, bool) or failed < 0:
            raise ScannerExecutionError("Checkov returned an invalid finding count")
        results = report.get("results")
        if results is None and failed == 0 and summary is report:
            continue
        checks = results.get("failed_checks") if isinstance(results, dict) else None
        if not isinstance(checks, list) or len(checks) != failed:
            raise ScannerExecutionError("Checkov returned an incomplete finding list")
        for item in checks:
            if not isinstance(item, dict):
                raise ScannerExecutionError("Checkov returned an invalid finding")
            code = item.get("check_id")
            path = item.get("file_abs_path")
            line_range = item.get("file_line_range")
            line = (
                _safe_line(line_range[0]) if isinstance(line_range, list) and line_range else None
            )
            if (
                not isinstance(code, str)
                or re.fullmatch(r"CKV(?:2)?_[A-Z0-9_]{1,120}", code) is None
                or not isinstance(path, str)
                or line is None
            ):
                raise ScannerExecutionError("Checkov returned an invalid finding location")
            container_path = PurePosixPath(path)
            if ".." in container_path.parts:
                raise ScannerExecutionError("Checkov returned a path outside the target")
            try:
                relative = container_path.relative_to(CONTAINER_ROOT)
                local_path = (root / Path(*relative.parts)).resolve()
                source_path = local_path.relative_to(root.resolve()).as_posix()
            except (OSError, ValueError):
                raise ScannerExecutionError("Checkov returned a path outside the target") from None
            if not local_path.is_file() or source_path == ".":
                raise ScannerExecutionError("Checkov returned an unknown target")
            fingerprint = _fingerprint("checkov", "code_security", code, "", "", source_path, line)
            findings[fingerprint] = NormalizedFinding(
                source="checkov",
                kind="code_security",
                fingerprint=fingerprint,
                external_id=code,
                package_name="",
                package_version="",
                severity="UNKNOWN",
                title=f"Checkov {code}",
                affected_range="",
                fixed_version="",
                source_path=source_path,
                line_number=line,
                evidence={"rule_id": code},
            )
    return tuple(findings.values())


def _validate_targets(root: Path) -> None:
    count = 0
    size = 0

    def traversal_error(error: OSError) -> None:
        raise error

    try:
        for directory, subdirectories, filenames in os.walk(
            root, followlinks=False, onerror=traversal_error
        ):
            for name in subdirectories:
                if Path(directory) == root and name in (".checkov.yaml", ".checkov.yml"):
                    raise ScannerExecutionError("Checkov repository configuration is not a file")
                mode = (Path(directory) / name).lstat().st_mode
                if not stat.S_ISDIR(mode) or mode & 0o005 != 0o005:
                    raise ScannerExecutionError("Checkov target directory is not safely readable")
            for name in filenames:
                info = (Path(directory) / name).lstat()
                if not stat.S_ISREG(info.st_mode) or not info.st_mode & stat.S_IROTH:
                    raise ScannerExecutionError("Checkov target is not safely readable")
                count += 1
                size += info.st_size
                if count > MAX_ARCHIVE_MEMBERS or size > MAX_ARCHIVE_EXPANDED_BYTES:
                    raise ScannerExecutionError("Checkov target exceeds the snapshot limits")
    except OSError:
        raise ScannerExecutionError("Checkov target discovery failed") from None


def _cleanup(name: str, root: Path) -> None:
    try:
        result = run_process(
            ["docker", "rm", "-f", name],
            cwd=root,
            timeout_seconds=30,
            max_output_bytes=65536,
            allowed_exit_codes=frozenset({0, 1}),
        )
        if result.returncode and b"No such container" not in result.stderr:
            raise ScannerExecutionError("Checkov container cleanup failed")
    except ScannerExecutionError:
        logger.error("Could not clean up Checkov container %s", name)
        raise


def run_checkov(
    root: Path, *, timeout_seconds: int, max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
) -> tuple[ProcessResult, tuple[NormalizedFinding, ...]]:
    """Scan only a copied snapshot; Docker must already have the pinned image."""
    if sys.platform != "linux":
        raise ScannerExecutionError("Checkov isolation is supported only on Linux")
    root = root.resolve()
    _validate_targets(root)
    identifier = uuid.uuid4().hex
    helper = f"ciclosec-checkov-copy-{identifier}"
    scanner = f"ciclosec-checkov-scan-{identifier}"
    common = [
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
    ]

    def docker(arguments: list[str], *, scanner_output: bool = False) -> ProcessResult:
        return run_process(
            ["docker", *arguments],
            cwd=root,
            timeout_seconds=timeout_seconds + 30 if scanner_output else timeout_seconds,
            max_output_bytes=max_output_bytes if scanner_output else 65536,
            allowed_exit_codes=frozenset({0, 1}) if scanner_output else frozenset({0}),
        )

    image = (
        docker(
            [
                "image",
                "inspect",
                "--format",
                '{{.Id}} {{index .Config.Labels "tech.slopez.ciclosec.checkov-profile"}}',
                CHECKOV_IMAGE,
            ]
        )
        .stdout.decode("ascii", errors="replace")
        .strip()
    )
    match = re.fullmatch(r"(sha256:[0-9a-f]{64}) " + re.escape(CHECKOV_PROFILE), image)
    if match is None:
        raise ScannerExecutionError("Checkov offline image is unavailable or invalid")
    image_id = match.group(1)

    try:
        docker(
            [
                "run",
                "-d",
                *common,
                "--name",
                helper,
                "--pids-limit=16",
                "--memory=128m",
                "--volume",
                str(CONTAINER_ROOT),
                "--entrypoint",
                "sleep",
                image_id,
                str(3 * timeout_seconds + 180),
            ]
        )
        docker(["cp", f"{root}/.", f"{helper}:{CONTAINER_ROOT}"])
        docker(
            [
                "exec",
                "--user=0:0",
                helper,
                "rm",
                "-f",
                "--",
                f"{CONTAINER_ROOT}/.checkov.yaml",
                f"{CONTAINER_ROOT}/.checkov.yml",
            ]
        )
        result = docker(
            [
                "run",
                *common,
                "--name",
                scanner,
                "--pids-limit=128",
                "--memory=1g",
                "--cpus=1",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=256m",
                "--env",
                "HOME=/tmp",
                "--env",
                "TMPDIR=/tmp",
                "--volumes-from",
                f"{helper}:ro",
                "--workdir",
                "/tmp",
                "--entrypoint",
                "timeout",
                image_id,
                "--signal=KILL",
                str(timeout_seconds),
                "checkov",
                "-d",
                str(CONTAINER_ROOT),
                "--framework",
                "terraform",
                "cloudformation",
                "kubernetes",
                "--skip-download",
                "--download-external-modules",
                "false",
                "--output",
                "json",
                "--quiet",
            ],
            scanner_output=True,
        )
        findings = parse_checkov_output(result.stdout, root)
    finally:
        try:
            _cleanup(scanner, root)
        finally:
            _cleanup(helper, root)
    return result, findings
