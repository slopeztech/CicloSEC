import json
import sys
from pathlib import Path

import pytest

from ciclosec.scanners import checkov
from ciclosec.scanners.process import ProcessResult, ScannerExecutionError


def report(path: str = "/ciclosec-repository/main.tf") -> bytes:
    return json.dumps(
        {
            "check_type": "terraform",
            "summary": {
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "parsing_errors": 0,
                "checkov_version": "3.4.14",
            },
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_18",
                        "file_abs_path": path,
                        "file_line_range": [1, 2],
                        "code_block": "SECRET_SENTINEL",
                        "check_name": "SECRET_SENTINEL",
                    }
                ]
            },
        }
    ).encode()


def test_checkov_redacts_and_rejects_external_paths(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text("synthetic", encoding="utf-8")
    findings = checkov.parse_checkov_output(report(), tmp_path)
    assert len(findings) == 1
    assert findings[0].source_path == "main.tf"
    assert findings[0].external_id == "CKV_AWS_18"
    assert "SECRET_SENTINEL" not in repr(findings)
    with pytest.raises(ScannerExecutionError):
        checkov.parse_checkov_output(report("/outside/main.tf"), tmp_path)


@pytest.mark.parametrize("field", ["parsing_errors", "skipped"])
def test_checkov_rejects_incomplete_results(tmp_path: Path, field: str) -> None:
    data = json.loads(report())
    data["summary"][field] = 1
    with pytest.raises(ScannerExecutionError):
        checkov.parse_checkov_output(json.dumps(data).encode(), tmp_path)


def test_checkov_rejects_untrusted_image_before_starting_containers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(checkov.sys, "platform", "linux")

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        assert arguments[1:3] == ["image", "inspect"]
        return ProcessResult(0, f"sha256:{'a' * 64} unexpected".encode(), b"")

    monkeypatch.setattr(checkov, "run_process", run)
    with pytest.raises(ScannerExecutionError, match="image"):
        checkov.run_checkov(tmp_path, timeout_seconds=30)


def test_checkov_uses_isolated_containers_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "main.tf").write_text("synthetic", encoding="utf-8")
    monkeypatch.setattr(checkov.sys, "platform", "linux")
    calls: list[list[str]] = []

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        calls.append(arguments)
        if arguments[1:3] == ["image", "inspect"]:
            return ProcessResult(0, (f"sha256:{'a' * 64} {checkov.CHECKOV_PROFILE}").encode(), b"")
        if arguments[1] == "run" and "--volumes-from" in arguments:
            return ProcessResult(1, report(), b"")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(checkov, "run_process", run)
    _, findings = checkov.run_checkov(tmp_path, timeout_seconds=30)
    assert len(findings) == 1
    runs = [call for call in calls if call[1] == "run"]
    assert len(runs) == 2
    for call in runs:
        assert "--network=none" in call
        assert "--read-only" in call
        assert "--cap-drop=ALL" in call
        assert "--pull=never" in call
    assert any(arg.endswith(":ro") for arg in runs[1])
    assert len([call for call in calls if call[1:3] == ["rm", "-f"]]) == 2


@pytest.mark.skipif(
    sys.platform == "win32", reason="Native symlink creation may require privileges"
)
def test_checkov_rejects_symlink_before_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(checkov.sys, "platform", "linux")
    (tmp_path / "linked.tf").symlink_to(tmp_path.parent / "outside.tf")
    monkeypatch.setattr(checkov, "run_process", lambda *_a, **_kw: pytest.fail("Docker started"))
    with pytest.raises(ScannerExecutionError, match="readable"):
        checkov.run_checkov(tmp_path, timeout_seconds=30)


def test_checkov_removes_repository_configuration_only_from_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(checkov.sys, "platform", "linux")
    config = tmp_path / ".checkov.yaml"
    config.write_text("skip-check: all\n", encoding="utf-8")
    calls: list[list[str]] = []

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        calls.append(arguments)
        if arguments[1:3] == ["image", "inspect"]:
            return ProcessResult(0, (f"sha256:{'a' * 64} {checkov.CHECKOV_PROFILE}").encode(), b"")
        if "--volumes-from" in arguments:
            return ProcessResult(
                0, b'{"failed":0,"skipped":0,"parsing_errors":0,"checkov_version":"3.4.14"}', b""
            )
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(checkov, "run_process", run)
    checkov.run_checkov(tmp_path, timeout_seconds=30)
    exec_call = next(call for call in calls if call[1] == "exec")
    assert "/ciclosec-repository/.checkov.yaml" in exec_call
    assert "/ciclosec-repository/.checkov.yml" in exec_call
    assert config.read_text(encoding="utf-8") == "skip-check: all\n"


def test_checkov_cleans_both_containers_when_copy_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(checkov.sys, "platform", "linux")
    calls: list[list[str]] = []

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        calls.append(arguments)
        if arguments[1:3] == ["image", "inspect"]:
            return ProcessResult(0, (f"sha256:{'a' * 64} {checkov.CHECKOV_PROFILE}").encode(), b"")
        if arguments[1] == "cp":
            raise ScannerExecutionError("copy failed")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(checkov, "run_process", run)
    with pytest.raises(ScannerExecutionError, match="copy failed"):
        checkov.run_checkov(tmp_path, timeout_seconds=30)
    assert len([call for call in calls if call[1:3] == ["rm", "-f"]]) == 2


def test_checkov_does_not_hide_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(checkov.sys, "platform", "linux")

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        if arguments[1:3] == ["image", "inspect"]:
            return ProcessResult(0, (f"sha256:{'a' * 64} {checkov.CHECKOV_PROFILE}").encode(), b"")
        if arguments[1:3] == ["rm", "-f"]:
            return ProcessResult(1, b"", b"daemon unavailable")
        if "--volumes-from" in arguments:
            return ProcessResult(
                0, b'{"failed":0,"skipped":0,"parsing_errors":0,"checkov_version":"3.4.14"}', b""
            )
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(checkov, "run_process", run)
    with pytest.raises(ScannerExecutionError, match="cleanup failed"):
        checkov.run_checkov(tmp_path, timeout_seconds=30)
