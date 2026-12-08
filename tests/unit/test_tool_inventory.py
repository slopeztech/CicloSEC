"""Tests for bounded, allowlisted release metadata retrieval."""

import pytest

from ciclosec.web.tool_inventory import _latest_release


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, b'{"tag_name":"v1.2.3"}', "v1.2.3"),
        (302, b'{"tag_name":"v1.2.3"}', None),
        (200, b'{"tag_name":"bad/tag"}', None),
        (200, b"x" * 131073, None),
    ],
)
def test_release_lookup_validates_response(
    monkeypatch: pytest.MonkeyPatch, status: int, body: bytes, expected: str | None
) -> None:
    calls = []

    class Response:
        def __init__(self) -> None:
            self.status = status

        def read(self, size: int) -> bytes:
            return body[:size]

    class Connection:
        def __init__(self, host: str, timeout: int) -> None:
            calls.append((host, timeout))

        def request(self, method: str, path: str, headers: dict[str, str]) -> None:
            calls.append((method, path, headers))

        def getresponse(self) -> Response:
            return Response()

        def close(self) -> None:
            calls.append("closed")

    monkeypatch.setattr("ciclosec.web.tool_inventory.http.client.HTTPSConnection", Connection)
    if expected is None:
        with pytest.raises(ValueError):
            _latest_release("aquasecurity/trivy")
    else:
        assert _latest_release("aquasecurity/trivy") == expected
    assert calls[0] == ("api.github.com", 6)
    assert calls[1][1] == "/repos/aquasecurity/trivy/releases/latest"
    assert calls[-1] == "closed"
