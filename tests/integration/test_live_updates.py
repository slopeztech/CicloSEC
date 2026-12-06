"""Live-update authentication and PostgreSQL commit semantics."""

import asyncio

import psycopg
import pytest
from asgiref.sync import sync_to_async
from django.contrib.auth import get_user_model
from django.db import connection, connections, transaction
from django.test import AsyncClient
from django.utils import timezone

from ciclosec.assets.models import Asset
from ciclosec.scans.models import ReportHistoryEntry


@pytest.mark.django_db(transaction=True)
def test_live_events_rejects_anonymous_and_unsupported_database() -> None:
    client = AsyncClient()
    assert asyncio.run(client.get("/events/dashboard/")).status_code == 403
    user = get_user_model().objects.create_user(username="live-user")
    client.force_login(user)
    if connection.vendor != "postgresql":
        assert asyncio.run(client.get("/events/dashboard/")).status_code == 503


@pytest.mark.django_db(transaction=True)
def test_postgres_notifications_follow_commit_and_cover_bulk_updates() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL notifications require PostgreSQL")
    parameters = connection.get_connection_params()
    with psycopg.connect(**parameters, autocommit=True) as listener:
        listener.execute("LISTEN ciclosec_dashboard")
        try:
            with transaction.atomic():
                Asset.objects.create(name="rollback fixture", kind=Asset.Kind.REPOSITORY)
                raise ValueError("rollback")
        except ValueError:
            pass
        assert not list(listener.notifies(timeout=0.1, stop_after=1))
        asset = Asset.objects.create(name="commit fixture", kind=Asset.Kind.REPOSITORY)
        assert len(list(listener.notifies(timeout=2, stop_after=1))) == 1
        Asset.objects.filter(pk=asset.pk).update(name="bulk update fixture")
        assert len(list(listener.notifies(timeout=2, stop_after=1))) == 1
        user = get_user_model().objects.create_user(username="live-report")
        ReportHistoryEntry.objects.create(
            actor=user, asset_id_value=asset.pk, format="json", channel="api",
            created_at=timezone.now(),
        )
        assert len(list(listener.notifies(timeout=2, stop_after=1))) == 1


@pytest.mark.django_db(transaction=True)
def test_authenticated_asgi_stream_emits_committed_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("PostgreSQL notifications require PostgreSQL")
    from ciclosec.web import live

    database = connection.settings_dict
    url = (
        f"postgresql://{database['USER']}:{database['PASSWORD']}"
        f"@{database['HOST']}:{database['PORT']}/{database['NAME']}"
    )
    monkeypatch.setattr(live, "resolve_environment_value", lambda _: url)
    monkeypatch.setattr(live, "STREAM_SECONDS", 1)
    client = AsyncClient()
    user = get_user_model().objects.create_user(username="live-stream")
    client.force_login(user)

    def create_asset() -> None:
        try:
            Asset.objects.create(name="live event fixture", kind=Asset.Kind.REPOSITORY)
        finally:
            connections.close_all()

    async def exercise() -> None:
        response = await client.get("/events/dashboard/")
        assert response.status_code == 200
        assert response["Content-Type"] == "text/event-stream"
        stream = response.streaming_content
        assert b"event: ready" in await anext(stream)
        await sync_to_async(create_asset)()
        assert b"event: changed" in await asyncio.wait_for(anext(stream), 5)
        trailing = []
        async for _ in stream:
            trailing.append(_)
        assert any(b"event: reconnect" in chunk for chunk in trailing)

    with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
        runner.run(exercise())
    assert live._streams == 0
