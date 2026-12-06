"""Authenticated, bounded PostgreSQL change notifications for the dashboard."""

import asyncio
import logging
from collections.abc import AsyncIterator

import psycopg
from django.conf import settings
from django.http import HttpRequest, HttpResponse, HttpResponseBase, StreamingHttpResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from ciclosec.common.config import resolve_environment_value

logger = logging.getLogger(__name__)
STREAM_SECONDS = 60
MAX_STREAMS = 32
_streams = 0


@never_cache
@require_GET
async def live_events(request: HttpRequest) -> HttpResponseBase:
    global _streams
    user = await request.auser()
    if not user.is_authenticated or not user.is_active:
        return HttpResponse(status=403)
    if not hasattr(request, "scope") or settings.DATABASES["default"]["ENGINE"] != (
        "django.db.backends.postgresql"
    ):
        return HttpResponse("Live notifications require ASGI and PostgreSQL.", status=503)
    url = resolve_environment_value(settings.CICLOSEC_CONFIG.database.url_env)
    if _streams >= MAX_STREAMS:
        return HttpResponse("Live notification capacity reached.", status=503)
    _streams += 1
    conn = None
    try:
        conn = await psycopg.AsyncConnection.connect(url, autocommit=True, connect_timeout=3)
        await conn.execute("LISTEN ciclosec_dashboard")
    except (psycopg.Error, OSError):
        try:
            if conn is not None:
                await conn.close()
        finally:
            _streams -= 1
        logger.warning("Dashboard live notifications are unavailable.")
        return HttpResponse("Live notifications unavailable.", status=503)
    except asyncio.CancelledError:
        try:
            if conn is not None:
                await conn.close()
        finally:
            _streams -= 1
        raise

    async def stream() -> AsyncIterator[bytes]:
        global _streams
        try:
            yield b"event: ready\ndata: connected\n\n"
            deadline = asyncio.get_running_loop().time() + STREAM_SECONDS
            while (remaining := deadline - asyncio.get_running_loop().time()) > 0:
                received = False
                async for _ in conn.notifies(timeout=min(15, remaining), stop_after=1):
                    received = True
                    yield b"event: changed\ndata: changed\n\n"
                if not received:
                    yield b": heartbeat\n\n"
            yield b"event: reconnect\ndata: reconnect\n\n"
        except (psycopg.Error, OSError):
            logger.warning("Dashboard live notification stream failed.")
        finally:
            try:
                await conn.close()
            finally:
                _streams -= 1

    response = StreamingHttpResponse(stream(), content_type="text/event-stream")
    response["X-Accel-Buffering"] = "no"
    response["Cache-Control"] = "no-store, no-transform"
    return response
