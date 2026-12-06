from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
import pytest

from ciclosec.assets import verification as v


@pytest.mark.parametrize(
    ("host", "expected"),
    [("EXAMPLE.COM.", "example.com"), ("bücher.example.com", "xn--bcher-kva.example.com")],
)
def test_normalize_host(host, expected):
    assert v.normalize_host(host) == expected


@pytest.mark.parametrize(
    "host",
    [
        "",
        "localhost",
        "thing.local",
        "thing.home.arpa",
        "example.test",
        "127.0.0.1",
        "::1",
        "[::1]",
        "https://example.com",
        "example.com:443",
        "user@example.com",
        "example.com/path",
        "example.com%00",
        "example.com\n",
        "a..com",
        "-x.com",
        "xn--.com",
        "example.com..",
        "192.168.1.1",
        "x_.com",
        "service.localdomain",
        "exam\u200dple.com",
        "example\u3002com",
    ],
)
def test_reject_unsafe_hosts(host):
    with pytest.raises(ValueError) as error:
        v.normalize_host(host)
    assert not isinstance(error.value, v.VerificationError)


@pytest.mark.parametrize(
    ("path", "expected"), [("/", "/"), ("/abc/", "/abc"), ("/abc/def", "/abc/def")]
)
def test_normalize_path_scope(path, expected):
    assert v.normalize_path_scope(path) == expected


@pytest.mark.parametrize(
    "path",
    ["", "relative", "//x", "/a//b", "/a/../b", "/.", "/%2e", "/a?b", "/a#b", "/a\\b", "/a\n"],
)
def test_reject_ambiguous_path_scope(path):
    with pytest.raises(ValueError) as error:
        v.normalize_path_scope(path)
    assert not isinstance(error.value, v.VerificationError)


def test_challenge_is_random_and_url_safe():
    first, second = v.generate_challenge(), v.generate_challenge()
    assert first != second
    assert len(first) >= 43
    assert v._TOKEN.fullmatch(first)


def test_dns_txt_exact_concatenated_and_no_search(monkeypatch):
    resolver = Mock(
        return_value=[
            SimpleNamespace(strings=(b"other",)),
            SimpleNamespace(strings=(b"secret", b"-token")),
        ]
    )
    monkeypatch.setattr(v.dns.resolver, "resolve", resolver)
    assert v.verify_dns_txt("EXAMPLE.COM", "secret-token")
    assert not v.verify_dns_txt("example.com", "secret")
    resolver.assert_called_with(
        "_ciclosec-verification.example.com.", "TXT", search=False, lifetime=v._DNS_TIMEOUT
    )


def test_dns_failure_and_malformed_records_are_explicit_and_safe(monkeypatch):
    resolver = Mock(side_effect=dns.exception.Timeout("secret-token"))
    monkeypatch.setattr(v.dns.resolver, "resolve", resolver)
    with pytest.raises(v.VerificationError) as error:
        v.verify_dns_txt("example.com", "secret-token")
    assert "secret-token" not in str(error.value)
    resolver.side_effect = None
    resolver.return_value = [SimpleNamespace(strings=("not bytes",))]
    with pytest.raises(v.VerificationError):
        v.verify_dns_txt("example.com", "secret-token")


class FakeSocket:
    def __init__(self, response):
        self.response = response
        self.connections = []
        self.sent = b""
        self.timeouts = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def connect(self, address):
        self.connections.append(address)

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        chunk, self.response = self.response[:size], self.response[size:]
        return chunk


@pytest.fixture
def network(monkeypatch):
    socket = FakeSocket(b"")
    resolver = Mock(return_value=[SimpleNamespace(address="8.8.8.8")])
    context = SimpleNamespace(wrap_socket=Mock(return_value=socket), keylog_filename="inherited")
    monkeypatch.setattr(v.dns.resolver, "resolve", resolver)
    monkeypatch.setattr(v.socket, "socket", Mock(return_value=socket))
    monkeypatch.setattr(v.ssl, "create_default_context", Mock(return_value=context))
    monkeypatch.setattr(v.socket, "getaddrinfo", Mock(side_effect=AssertionError("re-resolution")))
    return socket, resolver, context


def test_https_pins_address_and_uses_original_sni_without_credentials(network):
    socket, resolver, context = network
    socket.response = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nsecret-token"
    assert v.verify_https_file("EXAMPLE.COM", "secret-token")
    resolver.assert_called_once_with("example.com.", "A", search=False, lifetime=5.0)
    assert socket.connections == [("8.8.8.8", 443)]
    context.wrap_socket.assert_called_once_with(socket, server_hostname="example.com")
    assert context.keylog_filename is None
    assert b"Host: example.com\r\n" in socket.sent
    assert b"secret-token" not in socket.sent
    assert b"Authorization:" not in socket.sent
    assert b"Cookie:" not in socket.sent
    assert socket.timeouts and all(0 < timeout <= v._HTTPS_TIMEOUT for timeout in socket.timeouts)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "192.0.0.9",
        "192.88.99.1",
        "198.18.0.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "::ffff:8.8.8.8",
        "2002:0808:0808::1",
        "2001:0000::1",
        "64:ff9b::808:808",
        "64:ff9b:1::808:808",
    ],
)
def test_reject_special_addresses_before_connect(network, address):
    socket, resolver, _ = network
    resolver.return_value = [SimpleNamespace(address=address)]
    with pytest.raises(v.VerificationError):
        v.verify_https_file("example.com", "secret-token")
    assert not socket.connections


def test_rebinding_or_mixed_answers_fail_closed(network):
    socket, resolver, _ = network
    resolver.return_value = [
        SimpleNamespace(address="8.8.8.8"),
        SimpleNamespace(address="127.0.0.1"),
    ]
    with pytest.raises(v.VerificationError):
        v.verify_https_file("example.com", "secret-token")
    assert not socket.connections
    resolver.assert_called_once()


def test_rebinding_does_not_trigger_a_second_resolution(network):
    socket, resolver, _ = network
    resolver.side_effect = [
        [SimpleNamespace(address="8.8.8.8")],
        [SimpleNamespace(address="127.0.0.1")],
    ]
    socket.response = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nsecret-token"
    assert v.verify_https_file("example.com", "secret-token")
    assert socket.connections == [("8.8.8.8", 443)]
    resolver.assert_called_once()


def test_https_deadline_stops_slow_response(network, monkeypatch):
    socket, _, _ = network
    socket.response = b"HTTP/1.1 200 OK\r\n\r\nsecret-token"
    clock = iter([0, 0, 0, 0, 0, 11])
    monkeypatch.setattr(v.time, "monotonic", lambda: next(clock))
    with pytest.raises(v.VerificationError, match="timed out"):
        v.verify_https_file("example.com", "secret-token")


@pytest.mark.parametrize(
    "response",
    [
        b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 4097,
        b"HTTP/1.1 200 OK\r\nX: " + b"x" * 16384 + b"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
        b"not http",
    ],
)
def test_https_invalid_responses_raise(network, response):
    socket, _, _ = network
    socket.response = response
    with pytest.raises(v.VerificationError):
        v.verify_https_file("example.com", "secret-token")
    assert len(socket.connections) == 1


def test_https_mismatch_is_false(network):
    socket, _, _ = network
    socket.response = b"HTTP/1.0 200 OK\r\n\r\nsecret-token\n"
    assert not v.verify_https_file("example.com", "secret-token")


def test_https_network_error_does_not_expose_token(network):
    socket, _, _ = network
    socket.connect = Mock(side_effect=OSError("secret-token"))
    with pytest.raises(v.VerificationError) as error:
        v.verify_https_file("example.com", "secret-token")
    assert "secret-token" not in str(error.value)


def test_invalid_token_never_reaches_network(network):
    socket, resolver, _ = network
    with pytest.raises(ValueError):
        v.verify_https_file("example.com", "bad\r\ntoken")
    resolver.assert_not_called()
    assert not socket.connections
