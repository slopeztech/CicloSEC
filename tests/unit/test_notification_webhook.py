"""HTTPS webhook destination validation and request signing."""

import hashlib
import hmac
import json
import socket
from types import SimpleNamespace

import pytest
from django.utils import timezone

from ciclosec.notifications import delivery
from ciclosec.notifications.delivery import NotificationDeliveryError
from ciclosec.notifications.models import NotificationEvent


class _Response:
    def __init__(self, status: int) -> None:
        self.status = status


class _Connection:
    def __init__(self, hostname: str, address: str, *, status: int = 204) -> None:
        self.hostname = hostname
        self.address = address
        self.status = status
        self.request_args = None

    def request(self, method: str, path: str, *, body: bytes, headers: dict[str, str]) -> None:
        self.request_args = (method, path, body, headers)

    def getresponse(self) -> _Response:
        return _Response(self.status)

    def close(self) -> None:
        return None


def _route() -> SimpleNamespace:
    return SimpleNamespace(
        channel="webhook",
        webhook_url_env="CICLOSEC_TEST_WEBHOOK_URL",
        webhook_url_secret_provider="",
        webhook_url_secret_name="",
        signing_secret_env="CICLOSEC_TEST_WEBHOOK_SECRET",
        signing_secret_provider="",
        signing_secret_name="",
    )


def _event() -> NotificationEvent:
    return NotificationEvent(
        pk=42,
        event_type="new_vulnerability",
        project_id=7,
        dedupe_key="event:42",
        severity="critical",
        payload={"finding_id": 1, "vulnerability_id": "CVE-2026-1234"},
        created_at=timezone.now(),
    )


def test_webhook_pins_public_dns_and_signs_the_exact_payload(monkeypatch):
    monkeypatch.setenv("CICLOSEC_TEST_WEBHOOK_URL", "https://hooks.example.com/events?q=1")
    secret = "s" * 40
    monkeypatch.setenv("CICLOSEC_TEST_WEBHOOK_SECRET", secret)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
        ],
    )
    connections = []

    def connection_factory(hostname: str, address: str) -> _Connection:
        connection = _Connection(hostname, address)
        connections.append(connection)
        return connection

    monkeypatch.setattr(delivery, "_PinnedHTTPSConnection", connection_factory)
    delivery.send_notification(_route(), _event())

    connection = connections[0]
    method, path, body, headers = connection.request_args
    payload = json.loads(body)
    expected_signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert connection.hostname == "hooks.example.com"
    assert connection.address == "8.8.8.8"
    assert method == "POST"
    assert path == "/events?q=1"
    assert payload["event_id"] == 42
    assert headers["X-CicloSec-Signature"] == f"sha256={expected_signature}"
    assert headers["X-CicloSec-Event-Id"] == "42"


def test_webhook_resolves_url_and_signing_secret_from_authorized_store(monkeypatch):
    route = _route()
    route.webhook_url_env = ""
    route.webhook_url_secret_provider = "hashicorp_vault"
    route.webhook_url_secret_name = "notifications/url"
    route.signing_secret_env = ""
    route.signing_secret_provider = "aws_secrets_manager"
    route.signing_secret_name = "notifications/signing-key"
    resolved = []

    def resolve(provider: str, name: str) -> str:
        resolved.append((provider, name))
        return (
            "https://hooks.example.com/events"
            if name.endswith("/url")
            else "s" * 40
        )

    monkeypatch.setattr(
        "ciclosec.workflows.secret_actions.resolve_secret_value", resolve
    )
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
        ],
    )
    hostname, address, path, secret = delivery._webhook_target(route)

    assert (hostname, address, path) == ("hooks.example.com", "8.8.8.8", "/events")
    assert secret == b"s" * 40
    assert resolved == [
        ("hashicorp_vault", "notifications/url"),
        ("aws_secrets_manager", "notifications/signing-key"),
    ]


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example.com/notify",
        "https://user:password@hooks.example.com/notify",
        "https://hooks.example.com:8443/notify",
        "https://127.0.0.1/notify",
    ],
)
def test_webhook_rejects_unsafe_urls_before_connecting(monkeypatch, url):
    monkeypatch.setenv("CICLOSEC_TEST_WEBHOOK_URL", url)
    monkeypatch.setenv("CICLOSEC_TEST_WEBHOOK_SECRET", "s" * 40)
    connection_calls = []
    monkeypatch.setattr(
        delivery,
        "_PinnedHTTPSConnection",
        lambda *_args: connection_calls.append(True),
    )
    with pytest.raises(NotificationDeliveryError):
        delivery.send_notification(_route(), _event())
    assert not connection_calls


def test_webhook_blocks_private_dns_addresses_and_redirects(monkeypatch):
    monkeypatch.setenv("CICLOSEC_TEST_WEBHOOK_URL", "https://hooks.example.com/notify")
    monkeypatch.setenv("CICLOSEC_TEST_WEBHOOK_SECRET", "s" * 40)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
    )
    with pytest.raises(NotificationDeliveryError, match="webhook_address_blocked"):
        delivery.send_notification(_route(), _event())

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
        ],
    )
    monkeypatch.setattr(
        delivery,
        "_PinnedHTTPSConnection",
        lambda *_args: _Connection("hooks.example.com", "8.8.8.8", status=302),
    )
    with pytest.raises(NotificationDeliveryError, match="webhook_http_rejected"):
        delivery.send_notification(_route(), _event())
