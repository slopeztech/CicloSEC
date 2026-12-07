"""Bound SBOM upload bodies before Django buffers them."""

import re
from collections.abc import Awaitable, Callable, Mapping
from tempfile import SpooledTemporaryFile
from typing import Any

from ciclosec.inventory.limits import MAX_CI_REQUEST_BYTES

_UPLOAD_PATH = re.compile(r"(?:/api/ci/projects/[0-9]+/sbom-imports|/sbom/imports)/?\Z")
_CHUNK_SIZE = 65536

Message = Mapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
Application = Callable[[dict[str, Any], Receive, Send], Awaitable[None]]


class SBOMUploadLimit:
    def __init__(self, application: Application) -> None:
        self.application = application

    async def __call__(
        self, scope: dict[str, Any], receive: Receive, send: Send,
    ) -> None:
        if scope["type"] != "http":
            await self.application(scope, receive, send)
            return
        path = scope["path"]
        root_path = scope.get("root_path", "")
        if root_path and path.startswith(root_path + "/"):
            path = path[len(root_path):]
        if scope["method"] != "POST" or not _UPLOAD_PATH.fullmatch(path):
            await self.application(scope, receive, send)
            return

        lengths = [value for name, value in scope["headers"] if name.lower() == b"content-length"]
        if len(lengths) != 1 or not lengths[0].isdigit() or len(lengths[0]) > 10:
            await self._reject(send, 411)
            return
        declared_length = int(lengths[0])
        if declared_length > MAX_CI_REQUEST_BYTES:
            await self._reject(send, 413)
            return

        with SpooledTemporaryFile(max_size=_CHUNK_SIZE, mode="w+b") as body:
            received = 0
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                if message["type"] != "http.request":
                    raise ValueError("Unexpected ASGI message while reading request body.")
                chunk = message.get("body", b"")
                received += len(chunk)
                if received > MAX_CI_REQUEST_BYTES:
                    await self._reject(send, 413)
                    return
                if received > declared_length:
                    await self._reject(send, 400)
                    return
                body.write(chunk)
                if not message.get("more_body", False):
                    break
            if received != declared_length:
                await self._reject(send, 400)
                return
            body.seek(0)
            remaining: int | None = received

            async def replay() -> Message:
                nonlocal remaining
                if remaining is None:
                    return await receive()
                chunk = body.read(min(_CHUNK_SIZE, remaining))
                remaining -= len(chunk)
                more_body = remaining > 0
                if not more_body:
                    remaining = None
                return {"type": "http.request", "body": chunk, "more_body": more_body}

            await self.application(scope, replay, send)

    @staticmethod
    async def _reject(send: Send, status: int) -> None:
        await send({
            "type": "http.response.start", "status": status,
            "headers": [(b"content-type", b"text/plain"), (b"cache-control", b"no-store")],
        })
        await send({"type": "http.response.body", "body": b"Invalid or oversized request body."})
