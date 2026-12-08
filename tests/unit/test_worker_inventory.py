"""Worker version probes must remain bounded and report unavailable tools."""

import pytest

from ciclosec.scanners import worker_inventory
from ciclosec.scanners.process import ScannerExecutionError


def test_worker_version_probes_use_fixed_executables_and_report_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def probe(executable, root, *, timeout_seconds):
        calls.append((executable, timeout_seconds))
        if executable == "nmap":
            raise ScannerExecutionError("not found")
        return f"{executable} 1"

    def semgrep(root, *, timeout_seconds):
        calls.append(("semgrep", timeout_seconds))
        return "semgrep 1"

    monkeypatch.setattr(worker_inventory, "scanner_version", probe)
    monkeypatch.setattr(worker_inventory, "semgrep_version", semgrep)
    result = worker_inventory.collect_versions()
    assert result["nmap"] is None
    assert result["osv_scanner"] == "osv-scanner 1"
    assert result["semgrep"] == "semgrep 1"
    assert len(calls) == 7
    assert all(timeout == 4 for name, timeout in calls if name != "semgrep")
    assert ("semgrep", 30) in calls
