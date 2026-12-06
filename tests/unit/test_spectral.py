import json
import subprocess

import pytest

from ciclosec.scanners import spectral
from ciclosec.scanners.process import ProcessResult, ScannerCancelled, ScannerExecutionError

DOCUMENT = b'{"openapi":"3.0.3","info":{"title":"SECRET_SENTINEL","version":"1"},"paths":{}}'
IMAGE = f"sha256:{'a' * 64} {spectral.SPECTRAL_PROFILE}".encode()


def finding(**overrides: object) -> dict:
    return {
        "code": "ciclosec-info-title",
        "severity": 1,
        "range": {"start": {"line": 2, "character": 0}, "end": {"line": 2, "character": 4}},
        "message": "SECRET_SENTINEL",
        "path": ["SECRET_SENTINEL"],
        **overrides,
    }


def test_validate_json_and_yaml_without_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spectral, "run_process", lambda *_a, **_kw: pytest.fail("Docker called"))
    spectral.validate_openapi(DOCUMENT)
    spectral.validate_openapi(
        b"openapi: 3.1.0\ninfo:\n  title: example\n  version: '1'\n"
        b"components:\n  schemas:\n    Thing:\n      $ref: '#/components/schemas/Other'\n"
    )


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"x" * (spectral.MAX_OPENAPI_BYTES + 1),
        b"\xff",
        b"{}",
        b'{"openapi":"3.0.3","a":1,"a":2}',
        b"openapi: 3.0.3\nx: &x [1]\ny: *x\n",
        b"openapi: 3.0.3\nx: !!python/object/apply:os.system ['bad']",
        b"openapi: 3.0.3\nx: .nan",
        b"openapi: 3.0.3\nx: 2020-01-01",
        b'{"openapi":"3.0.3","x":{"$ref":"https://example.test/a"}}',
        b'{"openapi":"3.0.3","x":{"$ref":"file:///etc/passwd"}}',
        b'{"openapi":"3.0.3","x":{"$ref":"other.yaml#/x"}}',
        b'{"openapi":"3.0.3","x":{"$ref":"#%2Ffoo"}}',
        b'{"openapi":"3.0.3","x":{"$ref":"#/bad~2escape"}}',
        b'{"openapi":"3.0.3","x":{"$ref":null}}',
        b'{"openapi":"3.0.3","x":{"$id":"https://example.test/"}}',
        b'{"openapi":"3.0.3","x":{"id":"https://example.test/"}}',
        b'{"openapi":"3.0.3","x":{"$dynamicRef":"#/x"}}',
        ('{"openapi":"3.0.3","x":' + "[" * 100 + "0" + "]" * 100 + "}").encode(),
    ],
)
def test_invalid_documents_are_rejected_without_docker(
    content: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(spectral, "run_process", lambda *_a, **_kw: pytest.fail("Docker called"))
    with pytest.raises(spectral.SpectralError):
        spectral.validate_openapi(content)
    with pytest.raises(spectral.SpectralError):
        spectral.scan_openapi(content, timeout_seconds=30)


def test_parse_findings_discards_sensitive_fields() -> None:
    result = spectral._parse_output(json.dumps([finding()]).encode())
    assert result[0].rule == "ciclosec-info-title"
    assert result[0].severity == "WARNING"
    assert result[0].location == (2, 0, 2, 4)
    assert "SECRET_SENTINEL" not in repr(result)


@pytest.mark.parametrize(
    "report",
    [
        b"not-json",
        b"{}",
        b'[{"code":"ciclosec-info","code":"ciclosec-paths"}]',
        b"[NaN]",
        b"[" + b"9" * 5000 + b"]",
        b"x" * (spectral.MAX_OUTPUT_BYTES + 1),
        json.dumps([finding(code="SECRET_SENTINEL")]).encode(),
        json.dumps([finding(severity=True)]).encode(),
        json.dumps([finding(range={"start": {"line": -1, "character": 0}, "end": {}})]).encode(),
        json.dumps([finding()] * (spectral.MAX_FINDINGS + 1)).encode(),
    ],
)
def test_invalid_spectral_output_is_rejected(report: bytes) -> None:
    with pytest.raises(spectral.SpectralError):
        spectral._parse_output(report)


def fake_docker(monkeypatch: pytest.MonkeyPatch, *, report: bytes = b"[]") -> list[list[str]]:
    monkeypatch.setattr(spectral.sys, "platform", "linux")
    calls: list[list[str]] = []

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        calls.append(arguments)
        if arguments[1:3] == ["image", "inspect"]:
            return ProcessResult(0, IMAGE, b"")
        if "--volumes-from" in arguments:
            return ProcessResult(0, report, b"SECRET_SENTINEL")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(spectral, "run_process", run)
    monkeypatch.setattr(spectral, "_copy_input", lambda *_a: None)
    return calls


def test_scan_is_isolated_and_removes_anonymous_volume(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_docker(monkeypatch, report=json.dumps([finding()]).encode())
    result = spectral.scan_openapi(DOCUMENT, timeout_seconds=30)
    assert result.version == spectral.SPECTRAL_VERSION
    assert "SECRET_SENTINEL" not in repr(result)
    runs = [call for call in calls if call[1] == "run"]
    assert len(runs) == 2
    for call in runs:
        for flag in (
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--pull=never",
            "--pids-limit=64",
            "--memory=512m",
            "--cpus=1",
        ):
            assert flag in call
        assert "--privileged" not in call
        assert "--mount" not in call
        assert all("SECRET_SENTINEL" not in arg for arg in call)
    assert runs[0][runs[0].index("--volume") + 1] == "/ciclosec-input"
    assert runs[1][runs[1].index("--volumes-from") + 1].endswith(":ro")
    cleanup = [call for call in calls if call[1:3] == ["rm", "-f"]]
    assert len(cleanup) == 2
    assert "-v" in cleanup[1]


def test_cleanup_after_copy_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_docker(monkeypatch)

    def fail(*_args: object) -> None:
        raise spectral.SpectralError("copy failed")

    monkeypatch.setattr(spectral, "_copy_input", fail)
    with pytest.raises(spectral.SpectralError, match="copy failed"):
        spectral.scan_openapi(DOCUMENT, timeout_seconds=30)
    assert len([call for call in calls if call[1:3] == ["rm", "-f"]]) == 2
    assert "-v" in calls[-1]


def test_cleanup_after_scanner_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_docker(monkeypatch, report=b"malformed")
    with pytest.raises(spectral.SpectralError, match="invalid JSON"):
        spectral.scan_openapi(DOCUMENT, timeout_seconds=30)
    assert len([call for call in calls if call[1:3] == ["rm", "-f"]]) == 2
    assert "-v" in calls[-1]


def test_cancellation_stops_scanner_and_still_cleans_containers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = fake_docker(monkeypatch)
    original = spectral.run_process

    def run(arguments: list[str], **kwargs: object) -> ProcessResult:
        if "--volumes-from" in arguments:
            assert callable(kwargs["cancel_check"])
            raise ScannerCancelled("cancelled")
        return original(arguments, **kwargs)

    monkeypatch.setattr(spectral, "run_process", run)
    with pytest.raises(ScannerCancelled):
        spectral.scan_openapi(DOCUMENT, timeout_seconds=30, cancel_check=lambda: False)
    assert len([call for call in calls if call[1:3] == ["rm", "-f"]]) == 2


def test_cleanup_failure_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_docker(monkeypatch)

    def run(arguments: list[str], **_kwargs: object) -> ProcessResult:
        if arguments[1:3] == ["image", "inspect"]:
            return ProcessResult(0, IMAGE, b"")
        if arguments[1:3] == ["rm", "-f"]:
            raise ScannerExecutionError("SECRET_SENTINEL")
        return ProcessResult(0, b"[]", b"")

    monkeypatch.setattr(spectral, "run_process", run)
    with pytest.raises(spectral.SpectralError, match="cleanup failed") as error:
        spectral.scan_openapi(DOCUMENT, timeout_seconds=30)
    assert "SECRET_SENTINEL" not in str(error.value)


def test_rejects_bad_image_and_timeout_before_containers(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_docker(monkeypatch)
    with pytest.raises(spectral.SpectralError, match="timeout"):
        spectral.scan_openapi(DOCUMENT, timeout_seconds=True)
    assert not calls
    monkeypatch.setattr(
        spectral, "run_process", lambda *_a, **_kw: ProcessResult(0, b"invalid", b"")
    )
    with pytest.raises(spectral.SpectralError, match="image"):
        spectral.scan_openapi(DOCUMENT, timeout_seconds=30)


def test_copy_streams_archive_without_host_file(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    class Process:
        returncode = 0

        def communicate(self, data: bytes, timeout: int) -> tuple[None, None]:
            seen["data"] = data
            seen["timeout"] = timeout
            return None, None

    def popen(arguments: list[str], **kwargs: object) -> Process:
        seen["arguments"] = arguments
        seen["kwargs"] = kwargs
        return Process()

    monkeypatch.setattr(subprocess, "Popen", popen)
    spectral._copy_input("container", b'{"synthetic":true}', 10)
    assert seen["arguments"] == ["docker", "cp", "-", "container:/ciclosec-input"]
    assert b'{"synthetic":true}' in seen["data"]
    assert seen["kwargs"]["shell"] is False
    assert seen["timeout"] == 10


def test_copy_timeout_kills_docker_client(monkeypatch: pytest.MonkeyPatch) -> None:
    class Process:
        killed = False

        def communicate(self, data: bytes = b"", timeout: int = 0) -> tuple[None, None]:
            if not self.killed:
                raise subprocess.TimeoutExpired("docker", timeout)
            return None, None

        def kill(self) -> None:
            self.killed = True

    process = Process()
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: process)
    with pytest.raises(spectral.SpectralError, match="timed out"):
        spectral._copy_input("container", b"{}", 1)
    assert process.killed


def test_copy_stops_client_when_cancellation_is_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Process:
        killed = False

        def communicate(self, data: bytes | None = None, timeout: float = 0) -> tuple[None, None]:
            if not self.killed:
                raise subprocess.TimeoutExpired("docker", timeout)
            return None, None

        def poll(self) -> int | None:
            return 0 if self.killed else None

        def kill(self) -> None:
            self.killed = True

    process = Process()
    checks = iter([False, True])
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: process)
    with pytest.raises(ScannerCancelled):
        spectral._copy_input("container", b"{}", 10, lambda: next(checks))
    assert process.killed
