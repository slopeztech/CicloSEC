"""Streaming request limits for CI uploads."""

import asyncio
from typing import Any

from asgiref.testing import ApplicationCommunicator

from ciclosec.inventory.limits import MAX_CI_REQUEST_BYTES
from ciclosec.project.asgi_upload_limit import Receive, SBOMUploadLimit, Send


async def echo(scope: dict[str, Any], receive: Receive, send: Send) -> None:
    body = bytearray()
    while True:
        message = await receive()
        assert message["type"] == "http.request"
        body.extend(message.get("body", b""))
        if not message.get("more_body", False):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": bytes(body)})


def _scope(length: bytes | None, path: str = "/api/ci/projects/1/sbom-imports/") -> dict[str, Any]:
    return {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": path, "raw_path": path.encode(),
        "query_string": b"", "root_path": "",
        "headers": [] if length is None else [(b"content-length", length)],
    }


def test_upload_limit_preserves_exact_maximum_in_fragmented_body() -> None:
    async def run() -> None:
        content = b"x" * MAX_CI_REQUEST_BYTES
        app = ApplicationCommunicator(SBOMUploadLimit(echo), _scope(str(len(content)).encode()))
        await app.send_input({"type": "http.request", "body": content[:100], "more_body": True})
        await app.send_input({"type": "http.request", "body": content[100:], "more_body": False})
        assert (await app.receive_output())["status"] == 200
        assert (await app.receive_output())["body"] == content
        await app.wait()

    asyncio.run(run())


def test_upload_limit_rejects_declared_and_actual_oversize() -> None:
    async def run() -> None:
        declared = ApplicationCommunicator(
            SBOMUploadLimit(echo), _scope(str(MAX_CI_REQUEST_BYTES + 1).encode())
        )
        assert (await declared.receive_output())["status"] == 413
        await declared.receive_output()
        await declared.wait()

        streamed = ApplicationCommunicator(
            SBOMUploadLimit(echo), _scope(str(MAX_CI_REQUEST_BYTES).encode())
        )
        await streamed.send_input({
            "type": "http.request", "body": b"x" * MAX_CI_REQUEST_BYTES, "more_body": True,
        })
        await streamed.send_input({"type": "http.request", "body": b"x", "more_body": False})
        assert (await streamed.receive_output())["status"] == 413
        await streamed.receive_output()
        await streamed.wait()

    asyncio.run(run())


def test_upload_limit_rejects_missing_or_inaccurate_length() -> None:
    async def run() -> None:
        missing = ApplicationCommunicator(SBOMUploadLimit(echo), _scope(None))
        assert (await missing.receive_output())["status"] == 411
        await missing.receive_output()
        await missing.wait()
        mismatch = ApplicationCommunicator(SBOMUploadLimit(echo), _scope(b"3"))
        await mismatch.send_input({"type": "http.request", "body": b"xx"})
        assert (await mismatch.receive_output())["status"] == 400
        await mismatch.receive_output()
        await mismatch.wait()
        excess = ApplicationCommunicator(SBOMUploadLimit(echo), _scope(b"1"))
        await excess.send_input({"type": "http.request", "body": b"xx", "more_body": True})
        assert (await excess.receive_output())["status"] == 400
        await excess.receive_output()
        await excess.wait()

    asyncio.run(run())


def test_upload_limit_ignores_other_paths() -> None:
    async def run() -> None:
        app = ApplicationCommunicator(SBOMUploadLimit(echo), _scope(None, "/api/other/"))
        await app.send_input({"type": "http.request", "body": b"hello"})
        assert (await app.receive_output())["status"] == 200
        assert (await app.receive_output())["body"] == b"hello"
        await app.wait()

    asyncio.run(run())


def test_upload_limit_accepts_disconnect_without_calling_application() -> None:
    async def run() -> None:
        app = ApplicationCommunicator(SBOMUploadLimit(echo), _scope(b"2"))
        await app.send_input({"type": "http.request", "body": b"x", "more_body": True})
        await app.send_input({"type": "http.disconnect"})
        await app.wait()
        assert await app.receive_nothing()

    asyncio.run(run())


def test_actual_asgi_application_enforces_limit_before_django() -> None:
    from ciclosec.project.asgi import application

    async def run() -> None:
        app = ApplicationCommunicator(
            application, _scope(str(MAX_CI_REQUEST_BYTES + 1).encode())
        )
        assert (await app.receive_output())["status"] == 413
        await app.receive_output()
        await app.wait()
        scope = _scope(b"0")
        scope["headers"].append((b"host", b"localhost"))
        app = ApplicationCommunicator(application, scope)
        await app.send_input({"type": "http.request", "body": b""})
        assert (await app.receive_output())["status"] == 401
        await app.receive_output()
        await app.wait()

    asyncio.run(run())


def test_upload_limit_handles_root_path_and_duplicate_lengths() -> None:
    async def run() -> None:
        scope = _scope(b"1", "/prefix/api/ci/projects/1/sbom-imports/")
        scope["root_path"] = "/prefix"
        scope["headers"].append((b"content-length", b"1"))
        app = ApplicationCommunicator(SBOMUploadLimit(echo), scope)
        assert (await app.receive_output())["status"] == 411
        await app.receive_output()
        await app.wait()

    asyncio.run(run())


def test_upload_limit_also_protects_the_web_import() -> None:
    async def run() -> None:
        app = ApplicationCommunicator(
            SBOMUploadLimit(echo),
            _scope(str(MAX_CI_REQUEST_BYTES + 1).encode(), "/sbom/imports/"),
        )
        assert (await app.receive_output())["status"] == 413
        await app.receive_output()
        await app.wait()

    asyncio.run(run())
