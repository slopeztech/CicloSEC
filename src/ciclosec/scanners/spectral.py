"""Offline, isolated Spectral analysis of an uploaded OpenAPI document."""

from __future__ import annotations

import io
import json
import math
import re
import subprocess
import sys
import tarfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from yaml.events import AliasEvent, CollectionEndEvent, CollectionStartEvent, ScalarEvent

from ciclosec.scanners.process import (
    ScannerCancelled,
    ScannerExecutionError,
    _scanner_environment,
    run_process,
)

MAX_OPENAPI_BYTES = 1024 * 1024
MAX_CANONICAL_BYTES = 4 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_FINDINGS = 1000
MAX_DEPTH = 80
MAX_EVENTS = 100_000
SPECTRAL_VERSION = "6.15.0"
SPECTRAL_IMAGE = "ciclosec-spectral:6.15.0-offline-v1"
SPECTRAL_PROFILE = "offline-6.15.0-v1"
_RULES = frozenset(
    {
        "ciclosec-info",
        "ciclosec-info-title",
        "ciclosec-info-version",
        "ciclosec-info-description",
        "ciclosec-paths",
    }
)
_SEVERITIES = {0: "ERROR", 1: "WARNING", 2: "INFO", 3: "HINT"}
_INPUT_DIR = "/ciclosec-input"


class SpectralError(RuntimeError):
    """The document or isolated scan could not be processed safely."""


class SpectralCleanupError(SpectralError):
    """The isolated container or its volume could not be confirmed removed."""


@dataclass(frozen=True)
class SpectralFinding:
    rule: str
    severity: str
    location: tuple[int, int, int, int]
    title: str


@dataclass(frozen=True)
class SpectralResult:
    version: str
    findings: tuple[SpectralFinding, ...]


class _UniqueSafeLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise SpectralError("OpenAPI contains invalid or duplicate keys")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def _validated_document(content: bytes) -> bytes:
    if not isinstance(content, bytes) or not content or len(content) > MAX_OPENAPI_BYTES:
        raise SpectralError("OpenAPI content has an invalid size or type")
    try:
        text = content.decode("utf-8-sig")
        depth = 0
        for count, event in enumerate(yaml.parse(text, Loader=_UniqueSafeLoader), 1):
            if count > MAX_EVENTS or isinstance(event, AliasEvent):
                raise SpectralError("OpenAPI contains aliases or exceeds structural limits")
            if isinstance(event, (CollectionStartEvent, ScalarEvent)):
                if event.anchor is not None or event.tag is not None:
                    raise SpectralError("OpenAPI contains YAML anchors or explicit tags")
            if isinstance(event, CollectionStartEvent):
                depth += 1
                if depth > MAX_DEPTH:
                    raise SpectralError("OpenAPI exceeds structural limits")
            elif isinstance(event, CollectionEndEvent):
                depth -= 1
        document = yaml.load(text, Loader=_UniqueSafeLoader)
    except (UnicodeDecodeError, yaml.YAMLError, RecursionError, ValueError):
        raise SpectralError("OpenAPI is not valid UTF-8 JSON or YAML") from None
    if not isinstance(document, dict):
        raise SpectralError("OpenAPI must be an object")
    version = document.get("openapi")
    if (
        not (
            isinstance(version, str)
            and re.fullmatch(r"3\.(?:0|1)\.\d+(?:-[0-9A-Za-z.-]+)?", version)
        )
        and document.get("swagger") != "2.0"
    ):
        raise SpectralError("OpenAPI version is missing or unsupported")

    pending = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                if key in {"$id", "$schema", "$dynamicRef", "$recursiveRef", "$anchor"} or (
                    key == "id" and isinstance(child, str)
                ):
                    raise SpectralError("OpenAPI contains unsupported schema resolution directives")
                if key == "$ref":
                    if (
                        not isinstance(child, str)
                        or not (child == "#" or child.startswith("#/"))
                        or "%" in child
                        or "\\" in child
                        or any(ord(char) < 32 or ord(char) == 127 for char in child)
                        or re.search(r"~(?![01])", child)
                    ):
                        raise SpectralError("OpenAPI contains an invalid or external reference")
                pending.append(child)
        elif isinstance(value, list):
            pending.extend(value)
        elif value is not None and type(value) not in (str, int, float, bool):
            raise SpectralError("OpenAPI contains a non-JSON value")
        elif isinstance(value, float) and not math.isfinite(value):
            raise SpectralError("OpenAPI contains a non-JSON value")
    try:
        canonical = json.dumps(document, ensure_ascii=True, indent=2, allow_nan=False).encode()
    except (ValueError, RecursionError, OverflowError):
        raise SpectralError("OpenAPI cannot be represented safely") from None
    if len(canonical) > MAX_CANONICAL_BYTES:
        raise SpectralError("OpenAPI exceeds the normalized size limit")
    return canonical


def validate_openapi(content: bytes) -> None:
    """Validate an uploaded document without accessing Docker or the network."""
    _validated_document(content)


def _parse_output(payload: bytes) -> tuple[SpectralFinding, ...]:
    if len(payload) > MAX_OUTPUT_BYTES:
        raise SpectralError("Spectral returned an oversized report")

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise SpectralError("Spectral returned invalid JSON")
            result[key] = value
        return result

    def invalid_constant(_value: str) -> None:
        raise SpectralError("Spectral returned invalid JSON")

    try:
        report = json.loads(
            payload, object_pairs_hook=unique_pairs, parse_constant=invalid_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SpectralError("Spectral returned invalid JSON") from None
    if not isinstance(report, list) or len(report) > MAX_FINDINGS:
        raise SpectralError("Spectral returned an invalid or oversized report")
    findings = []
    for item in report:
        if not isinstance(item, dict):
            raise SpectralError("Spectral returned an invalid finding")
        rule = item.get("code")
        severity = item.get("severity")
        span = item.get("range")
        if (
            not isinstance(rule, str)
            or rule not in _RULES
            or type(severity) is not int
            or severity not in _SEVERITIES
            or not isinstance(span, dict)
            or not isinstance(span.get("start"), dict)
            or not isinstance(span.get("end"), dict)
        ):
            raise SpectralError("Spectral returned an invalid finding")
        location = tuple(
            span[point].get(axis) for point in ("start", "end") for axis in ("line", "character")
        )
        if (
            any(type(n) is not int or n < 0 or n > MAX_CANONICAL_BYTES for n in location)
            or location[:2] > location[2:]
        ):
            raise SpectralError("Spectral returned an invalid location")
        findings.append(SpectralFinding(rule, _SEVERITIES[severity], location, f"Spectral {rule}"))
    return tuple(findings)


def _copy_input(
    container: str, canonical: bytes, timeout_seconds: int,
    cancel_check: Callable[[], bool] | None = None,
) -> None:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        info = tarfile.TarInfo("openapi.json")
        info.size = len(canonical)
        info.mode = 0o444
        info.uid = info.gid = 65534
        tar.addfile(info, io.BytesIO(canonical))
    try:
        process = subprocess.Popen(
            ["docker", "cp", "-", f"{container}:{_INPUT_DIR}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=Path(__file__).parent,
            env=_scanner_environment(),
            shell=False,
        )
        try:
            if cancel_check is None:
                process.communicate(archive.getvalue(), timeout=timeout_seconds)
            else:
                deadline = time.monotonic() + timeout_seconds
                data: bytes | None = archive.getvalue()
                while True:
                    if cancel_check():
                        raise ScannerCancelled("Spectral input copy cancelled")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired("docker cp", timeout_seconds)
                    try:
                        process.communicate(data, timeout=min(remaining, 0.25))
                        break
                    except subprocess.TimeoutExpired:
                        data = None
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise SpectralError("Spectral input copy timed out") from None
        except ScannerCancelled:
            process.kill()
            process.communicate()
            raise
        except OSError:
            try:
                process.kill()
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                pass
            raise SpectralError("Spectral input copy failed") from None
        finally:
            if cancel_check is not None and process.poll() is None:
                process.kill()
                process.communicate()
        if process.returncode != 0:
            raise SpectralError("Spectral input copy failed")
    except OSError:
        raise SpectralError("Spectral input copy failed") from None


def scan_openapi(
    content: bytes, *, timeout_seconds: int, cancel_check: Callable[[], bool] | None = None
) -> SpectralResult:
    """Scan only after the caller has explicitly authorized the Docker daemon."""
    canonical = _validated_document(content)
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 600:
        raise SpectralError("Spectral timeout must be between 1 and 600 seconds")
    if sys.platform != "linux":
        raise SpectralError("Spectral isolation is supported only on Linux")
    cwd = Path(__file__).parent
    identifier = uuid.uuid4().hex
    helper = f"ciclosec-spectral-copy-{identifier}"
    scanner = f"ciclosec-spectral-scan-{identifier}"

    def docker(arguments: list[str], *, scan: bool = False, cleanup: bool = False) -> Any:
        try:
            return run_process(
                ["docker", *arguments],
                cwd=cwd,
                timeout_seconds=30 if cleanup else timeout_seconds + (30 if scan else 0),
                max_output_bytes=MAX_OUTPUT_BYTES if scan else 65536,
                allowed_exit_codes=frozenset({0, 1}) if scan or cleanup else frozenset({0}),
                cancel_check=None if cleanup else cancel_check,
            )
        except ScannerCancelled:
            raise
        except ScannerExecutionError:
            raise SpectralError("Spectral Docker operation failed") from None

    image = (
        docker(
            [
                "image",
                "inspect",
                "--format",
                '{{.Id}} {{index .Config.Labels "tech.slopez.ciclosec.spectral-profile"}}',
                SPECTRAL_IMAGE,
            ]
        )
        .stdout.decode("ascii", errors="replace")
        .strip()
    )
    match = re.fullmatch(r"(sha256:[0-9a-f]{64}) " + re.escape(SPECTRAL_PROFILE), image)
    if match is None:
        raise SpectralError("Spectral offline image is unavailable or invalid")
    image_id = match.group(1)
    common = [
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--pids-limit=64",
        "--memory=512m",
        "--cpus=1",
    ]
    try:
        docker(
            [
                "run",
                "-d",
                *common,
                "--name",
                helper,
                "--volume",
                _INPUT_DIR,
                "--entrypoint",
                "sleep",
                image_id,
                str(3 * timeout_seconds + 180),
            ]
        )
        _copy_input(helper, canonical, timeout_seconds, cancel_check)
        result = docker(
            [
                "run",
                "--rm",
                *common,
                "--name",
                scanner,
                "--volumes-from",
                f"{helper}:ro",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=64m",
                "--workdir",
                "/opt/ciclosec",
                "--env",
                "HOME=/tmp",
                "--entrypoint",
                "timeout",
                image_id,
                "--signal=KILL",
                str(timeout_seconds),
                "/opt/ciclosec/node_modules/.bin/spectral",
                "lint",
                f"{_INPUT_DIR}/openapi.json",
                "--ruleset",
                "/opt/ciclosec/ruleset.yaml",
                "--format",
                "json",
                "--fail-severity",
                "error",
            ],
            scan=True,
        )
        findings = _parse_output(result.stdout)
        if (result.returncode == 1) != any(item.severity == "ERROR" for item in findings):
            raise SpectralError("Spectral returned an inconsistent exit status")
    finally:
        failed = False
        for name, volume in ((scanner, False), (helper, True)):
            try:
                cleanup = docker(["rm", "-f", *(["-v"] if volume else []), name], cleanup=True)
                if cleanup.returncode and b"No such container" not in cleanup.stderr:
                    failed = True
            except SpectralError:
                failed = True
        if failed:
            raise SpectralCleanupError("Spectral container or volume cleanup failed") from None
    return SpectralResult(SPECTRAL_VERSION, findings)
