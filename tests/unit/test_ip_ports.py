"""Nmap parsing, constrained arguments, and actual subprocess cancellation."""

import sys
import time
from pathlib import Path

import pytest

from ciclosec.scanners.ip_ports import parse_nmap_xml, scan_tcp_port
from ciclosec.scanners.process import (
    ProcessResult,
    ScannerCancelled,
    ScannerExecutionError,
    run_process,
)

OPEN = b"""<nmaprun><host><address addr="8.8.8.8" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.2" method="probed"/>
</port></ports></host></nmaprun>"""


def test_parse_only_the_requested_port_and_redact_remote_values() -> None:
    observation = parse_nmap_xml(OPEN, address="8.8.8.8", port=443)
    assert (observation.state, observation.product, observation.detection) == (
        "open", "nginx", "probed"
    )
    with pytest.raises(ScannerExecutionError):
        parse_nmap_xml(OPEN, address="8.8.4.4", port=443)
    with pytest.raises(ScannerExecutionError):
        parse_nmap_xml(OPEN, address="8.8.8.8", port=80)
    bad = OPEN.replace(b"nginx", b"&lt;script&gt;")
    assert parse_nmap_xml(bad, address="8.8.8.8", port=443).product == ""
    extra = (
        b'<nmaprun><host><address addr="8.8.8.8" addrtype="ipv4"/>'
        b'<ports><extraports state="filtered" count="1"/></ports></host></nmaprun>'
    )
    assert parse_nmap_xml(extra, address="8.8.8.8", port=80).state == "filtered"


def test_nmap_is_fixed_to_one_ip_and_port(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def fake_process(args: list[str], **kwargs: object) -> ProcessResult:
        seen.append(args)
        return ProcessResult(0, OPEN, b"")

    monkeypatch.setattr("ciclosec.scanners.ip_ports.run_process", fake_process)
    scan_tcp_port(address="8.8.8.8", port=443, timeout_seconds=10, cancel_check=lambda: False)
    assert seen[0][-1] == "8.8.8.8"
    assert seen[0][seen[0].index("-p") + 1] == "443"
    assert "-sT" in seen[0] and "-sV" in seen[0] and "--version-light" in seen[0]
    assert "-A" not in seen[0] and "--script" not in seen[0]


def test_cancellation_reaps_the_real_subprocess(tmp_path: Path) -> None:
    started = time.monotonic()
    with pytest.raises(ScannerCancelled):
        run_process(
            [sys.executable, "-c", "import time; time.sleep(20)"], cwd=tmp_path,
            timeout_seconds=10, max_output_bytes=1024,
            cancel_check=lambda: time.monotonic() - started > 0.3,
        )
    assert time.monotonic() - started < 5
