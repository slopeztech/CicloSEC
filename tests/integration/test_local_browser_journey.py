"""Opt-in browser acceptance against a disposable local CicloSec deployment."""

import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).with_name("local_browser_journey.cjs")
MCP_SCRIPT = Path(__file__).with_name("local_mcp_journey.py")


def validate_target(target: str, image: str, digest: str) -> None:
    url = urlsplit(target)
    if not (
        url.scheme == "http"
        and url.hostname == "127.0.0.1"
        and url.port
        and not url.username
        and not url.password
        and url.path in ("", "/")
        and not url.query
        and not url.fragment
    ):
        raise ValueError("Acceptance URL must be an HTTP loopback origin with a port")
    if not re.fullmatch(r"ciclosec-l4-fixture:[a-z0-9][a-z0-9._-]*", image):
        raise ValueError("Only a synthetic L4 image reference is allowed")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("The exact local synthetic image ID is required")


@pytest.mark.parametrize(
    ("target", "image", "digest"),
    [
        ("http://example.test:8000", "ciclosec-l4-fixture:test", "sha256:" + "a" * 64),
        ("http://127.0.0.1:8000", "private-image:latest", "sha256:" + "a" * 64),
        ("http://127.0.0.1:8000", "ciclosec-l4-fixture:test", "sha256:invalid"),
    ],
)
def test_acceptance_rejects_unsafe_targets(target: str, image: str, digest: str) -> None:
    with pytest.raises(ValueError):
        validate_target(target, image, digest)


@pytest.mark.skipif(
    os.environ.get("CICLOSEC_TEST_LOCAL_JOURNEY") != "1",
    reason="opt in to a disposable local deployment and synthetic image",
)
def test_local_image_scan_and_reports_in_browser() -> None:
    target = os.environ["CICLOSEC_TEST_LOCAL_URL"]
    image = os.environ["CICLOSEC_TEST_LOCAL_IMAGE"]
    digest = os.environ["CICLOSEC_TEST_LOCAL_IMAGE_ID"]
    validate_target(target, image, digest)
    url = urlsplit(target)
    for key in (
        "CICLOSEC_TEST_LOCAL_ADMIN",
        "CICLOSEC_TEST_LOCAL_ADMIN_PASSWORD",
        "CICLOSEC_TEST_LOCAL_READER",
        "CICLOSEC_TEST_LOCAL_READER_PASSWORD",
    ):
        assert os.environ[key]

    def docker(*args: str) -> str:
        return subprocess.run(
            ["docker", *args], cwd=ROOT, check=True, capture_output=True, text=True, timeout=30
        ).stdout.strip()

    context = docker("context", "show")
    endpoint = docker("context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}")
    assert endpoint.startswith(("npipe:", "unix:")), "Docker context must be local"
    assert docker("--context", context, "image", "inspect", image, "--format", "{{.Id}}") == digest
    container = os.environ["CICLOSEC_TEST_LOCAL_WEB_CONTAINER"]
    assert re.fullmatch(r"ciclosec-l4-[a-z0-9-]+-web-1", container)
    project = docker(
        "--context",
        context,
        "inspect",
        container,
        "--format",
        '{{index .Config.Labels "com.docker.compose.project"}}',
    )
    service = docker(
        "--context",
        context,
        "inspect",
        container,
        "--format",
        '{{index .Config.Labels "com.docker.compose.service"}}',
    )
    assert project.startswith("ciclosec-l4-") and service == "web"
    ports = json.loads(
        docker(
            "--context",
            context,
            "inspect",
            container,
            "--format",
            "{{json .NetworkSettings.Ports}}",
        )
    )
    assert {"HostIp": "127.0.0.1", "HostPort": str(url.port)} in ports["8000/tcp"]
    workers = docker(
        "--context",
        context,
        "ps",
        "--filter",
        f"label=com.docker.compose.project={project}",
        "--filter",
        "label=com.docker.compose.service=worker",
        "--format",
        "{{.Names}}",
    ).splitlines()
    assert len(workers) == 1, "Exactly one isolated worker is required"
    assert (
        docker(
            "--context",
            context,
            "exec",
            workers[0],
            "docker",
            "image",
            "inspect",
            image,
            "--format",
            "{{.Id}}",
        )
        == digest
    ), "Worker must resolve the same synthetic image"
    networks = json.loads(
        docker(
            "--context",
            context,
            "inspect",
            workers[0],
            "--format",
            "{{json .NetworkSettings.Networks}}",
        )
    )
    assert networks, "Worker must be connected to an internal network"
    for network in networks:
        assert (
            docker("--context", context, "network", "inspect", network, "--format", "{{.Internal}}")
            == "true"
        ), "All worker networks must be internal"
    result = subprocess.run(
        ["node", str(SCRIPT)],
        cwd=ROOT,
        env={**os.environ, "CICLOSEC_TEST_LOCAL_VERIFIED": "1"},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, f"Browser journey failed:\n{result.stdout}\n{result.stderr}"
    scan_id = json.loads(result.stdout.strip().splitlines()[-1])["scan_id"]
    mcp_input = {
        "scan_id": scan_id,
        "admin": os.environ["CICLOSEC_TEST_LOCAL_ADMIN"],
        "admin_password": os.environ["CICLOSEC_TEST_LOCAL_ADMIN_PASSWORD"],
        "reader": os.environ["CICLOSEC_TEST_LOCAL_READER"],
        "reader_password": os.environ["CICLOSEC_TEST_LOCAL_READER_PASSWORD"],
    }
    mcp = subprocess.run(
        [
            "docker",
            "--context",
            context,
            "exec",
            "-i",
            container,
            "python",
            "-c",
            MCP_SCRIPT.read_text(encoding="utf-8"),
        ],
        cwd=ROOT,
        input=json.dumps(mcp_input),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert mcp.returncode == 0, f"MCP journey failed:\n{mcp.stdout}\n{mcp.stderr}"
