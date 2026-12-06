from contextlib import contextmanager
from unittest.mock import Mock

import dns.exception
import dns.message
import dns.rrset
import pytest

from ciclosec.scanners import web_probes as p


class FakeSocket:
    def __init__(self, network, response):
        self.network = network
        self.response = response
        self.closed = False
        self.sent = b""

    def settimeout(self, timeout):
        assert self.network.active
        assert 0 < timeout <= p.TOTAL_SECONDS

    def connect(self, address):
        assert self.network.active
        assert address == ("8.8.8.8", 443) or address == ("8.8.8.8", 8080)
        self.network.connections.append(address)
        if self.network.connect_error:
            raise OSError("private connection error")

    def sendall(self, data):
        assert self.network.active
        self.sent += data
        self.network.requests.append(data)

    def recv(self, size):
        assert self.network.active
        assert 1 <= size <= 4096
        data, self.response = self.response[:size], self.response[size:]
        return data

    def close(self):
        assert self.network.active
        self.closed = True

    def getpeercert(self):
        return {"notAfter": "Jan  1 00:00:00 2099 GMT"}

    def version(self):
        return "TLSv1.3"


class Network:
    def __init__(self):
        self.active = False
        self.guards = 0
        self.dns_calls = []
        self.connections = []
        self.requests = []
        self.sockets = []
        self.records = {"A": ["8.8.8.8"], "AAAA": [], "CAA": [], "TXT": [], "DMARC": []}
        self.fail_dns = set()
        self.nxdomain = set()
        self.responses = [b"HTTP/1.1 200 OK\r\n\r\n"]
        self.connect_error = False
        self.exit_error = False

    @contextmanager
    def authorize(self):
        assert not self.active
        self.guards += 1
        self.active = True
        try:
            yield
        finally:
            assert all(sock.closed for sock in self.sockets)
            self.active = False
            if self.exit_error:
                raise OSError("authorization revoked")

    def query(self, request, server, **kwargs):
        assert self.active
        assert server == "192.168.1.1"
        assert kwargs["raise_on_truncation"]
        assert kwargs["one_rr_per_rrset"]
        assert 0 < kwargs["timeout"] <= p.DNS_SECONDS
        question = request.question[0]
        kind = dns.rdatatype.to_text(question.rdtype)
        name = question.name.to_text()
        assert name in ("example.com.", "_dmarc.example.com.")
        key = "DMARC" if name.startswith("_dmarc.") else kind
        self.dns_calls.append(key)
        if key in self.fail_dns:
            raise dns.exception.Timeout("secret from resolver")
        response = dns.message.make_response(request)
        if key in self.nxdomain:
            response.set_rcode(dns.rcode.NXDOMAIN)
            response.authority.append(dns.rrset.from_text(
                "example.com.", 60, "IN", "SOA",
                "ns.example.com. hostmaster.example.com. 1 2 3 4 5",
            ))
            return response
        if self.records[key]:
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", kind, *self.records[key])
            )
        return response

    def socket(self, family, kind):
        assert self.active
        assert family == p.socket.AF_INET and kind == p.socket.SOCK_STREAM
        response = self.responses.pop(0) if self.responses else b"HTTP/1.1 404 Not Found\r\n\r\n"
        sock = FakeSocket(self, response)
        self.sockets.append(sock)
        return sock

    def context(self, protocol):
        assert protocol == p.ssl.PROTOCOL_TLS_CLIENT
        network = self

        class FakeContext:
            def load_default_certs(self):
                assert network.active

            def wrap_bio(self, incoming, outgoing, server_hostname):
                assert network.active
                assert server_hostname == "example.com"

                class FakeTLS:
                    def do_handshake(self):
                        pass

                    def write(self, data):
                        outgoing.write(data)
                        return len(data)

                    def read(self, size):
                        if not incoming.pending:
                            raise p.ssl.SSLWantReadError()
                        return incoming.read(size)

                    def getpeercert(self):
                        return {"notAfter": "Jan  1 00:00:00 2099 GMT"}

                    def version(self):
                        return "TLSv1.3"

                return FakeTLS()

        return FakeContext()


@pytest.fixture
def net(monkeypatch):
    network = Network()
    network.real_context = p.ssl.SSLContext
    monkeypatch.setattr(
        p.dns.resolver, "get_default_resolver", lambda: Mock(nameservers=["192.168.1.1"])
    )
    monkeypatch.setattr(p.dns.query, "udp", network.query)
    monkeypatch.setattr(p.socket, "socket", network.socket)
    monkeypatch.setattr(p.socket, "getaddrinfo", Mock(side_effect=AssertionError("DNS rebinding")))
    monkeypatch.setattr(p.ssl, "SSLContext", network.context)
    return network


def probe(net, **overrides):
    args = {
        "kind": "web_service",
        "host": "EXAMPLE.COM",
        "scheme": "https",
        "port": 443,
        "path_scope": "/app",
        "authorize": net.authorize,
    }
    args.update(overrides)
    return p.probe_target(**args)


def test_pinned_connection_guarded_dns_http_tls_and_no_secrets(net):
    net.responses = [
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Security-Policy: secret-header\r\n"
        b"Set-Cookie: session=secret-cookie; Secure; HttpOnly; SameSite=Lax\r\n"
        b"Set-Cookie: other=secret-other\r\n\r\nsecret-body"
    ]
    result = probe(net)
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]
    assert net.guards == 6
    assert net.connections == [("8.8.8.8", 443)]
    assert net.sockets[0].closed
    assert b"GET /app HTTP/1.1\r\nHost: example.com\r\n" in net.requests[0]
    assert b"Cookie:" not in net.requests[0] and b"Authorization:" not in net.requests[0]
    assert result.checks["tls"].value["verified"] is True
    assert result.checks["tls"].value["negotiated_version"] == "TLSv1.3"
    assert result.checks["tls"].value["remaining_seconds"] > 0
    assert result.checks["cookies"].value == {
        "total": 2,
        "secure": 1,
        "http_only": 1,
        "same_site": 1,
    }
    assert result.checks["security_txt"].status == "skipped"
    assert "secret" not in repr(result)


def test_root_scope_two_connections_each_closed_in_guard(net):
    result = probe(net, path_scope="/")
    assert net.guards == 7
    assert len(net.connections) == 2
    assert b"GET /.well-known/security.txt HTTP/1.1" in net.requests[1]
    assert result.checks["security_txt"].value == {"status": 404}


def test_spf_and_dmarc_count_only_matching_txt_records_without_exposing_values(net):
    net.records["TXT"] = ['"v=spf1 " "include:secret.example -all"', '"unrelated secret"']
    net.records["DMARC"] = ['"v=DMARC1; p=reject; rua=mailto:secret@example.com"']
    result = probe(net)
    assert result.checks["dns_spf"].value == {"count": 1}
    assert result.checks["dns_dmarc"].value == {"count": 1}
    assert "secret" not in repr(result)


def test_spf_and_dmarc_failures_do_not_claim_absence(net):
    net.fail_dns.update({"TXT", "DMARC"})
    result = probe(net)
    assert result.checks["dns_spf"].status == "unavailable"
    assert result.checks["dns_dmarc"].status == "unavailable"
    assert result.checks["http"].status == "available"


def test_dmarc_nxdomain_with_negative_soa_is_reported_as_absent(net):
    net.nxdomain.add("DMARC")
    result = probe(net)
    assert result.checks["dns_dmarc"] == p.ProbeCheck("available", {"count": 0})


def test_dmarc_nxdomain_without_matching_soa_is_unavailable(net, monkeypatch):
    net.nxdomain.add("DMARC")
    original = net.query

    def query(request, server, **kwargs):
        response = original(request, server, **kwargs)
        if net.dns_calls[-1] == "DMARC":
            response.authority.clear()
        return response

    monkeypatch.setattr(p.dns.query, "udp", query)
    result = probe(net)
    assert result.checks["dns_dmarc"].status == "unavailable"


def test_exact_security_path_is_not_requested_twice(net):
    result = probe(net, path_scope=p.SECURITY_PATH)
    assert len(net.requests) == 1
    assert result.checks["security_txt"].value == {"status": 200}


def test_security_txt_descendant_only_with_segment_scope(net):
    result = probe(net, path_scope="/.well-known")
    assert len(net.requests) == 2
    assert result.checks["security_txt"].status == "available"
    net.requests.clear()
    result = probe(net, path_scope="/.well-knownx")
    assert result.checks["security_txt"].status == "skipped"
    assert len(net.requests) == 1


@pytest.mark.parametrize(
    ("location", "classification"),
    [
        ("/app/child?private=secret", "in_scope"),
        ("/application", "out_of_scope"),
        ("https://example.com:444/app", "different_origin"),
        ("http://example.com/app", "different_origin"),
        ("https://evil.com/app?secret", "different_origin"),
        ("https://user:password@example.com/app", "unknown"),
        ("/app/%2e%2e/private", "unknown"),
        ("//evil.com/app", "different_origin"),
    ],
)
def test_redirect_only_classified_never_followed_or_stored(net, location, classification):
    net.responses = [f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n".encode()]
    result = probe(net)
    assert result.checks["redirect"].value == classification
    assert len(net.connections) == 1
    assert location not in repr(result)


@pytest.mark.parametrize(
    ("location", "classification"),
    [
        ("https://example.com/app?secret=value", "https_upgrade"),
        ("https://example.com:443/outside", "https_upgrade"),
        ("https://example.com:8443/app", "different_origin"),
        ("https://example.com:0/app", "different_origin"),
        ("https://other.com/app", "different_origin"),
        ("https://user:password@example.com/app", "unknown"),
    ],
)
def test_http_https_upgrade_is_safe_label_only(net, location, classification):
    net.responses = [f"HTTP/1.1 301 Moved\r\nLocation: {location}\r\n\r\n".encode()]
    result = probe(net, scheme="http", port=8080)
    assert result.checks["redirect"].value == classification
    assert net.connections == [("8.8.8.8", 8080)]
    assert len(net.requests) == 1
    assert location not in repr(result)


@pytest.mark.parametrize(
    "answers",
    [
        ["8.8.8.8", "127.0.0.1"],
        ["100.64.0.1"],
        ["192.88.99.1"],
        ["203.0.113.1"],
        [],
    ],
)
def test_unsafe_or_mixed_addresses_fail_closed(net, answers):
    net.records["A"] = answers
    result = probe(net)
    assert not net.connections
    assert result.checks["http"].status == "unavailable"
    assert not result.findings


@pytest.mark.parametrize("ipv6", ["::1", "64:ff9b::808:808", "2001:4860:4860::8888"])
def test_ipv6_is_reported_but_ipv4_is_the_only_network_destination(net, ipv6):
    net.records["AAAA"] = [ipv6]
    result = probe(net)
    assert result.checks["dns_aaaa"].value == {"count": 1}
    assert net.connections == [("8.8.8.8", 443)]
    assert result.checks["http"].status == "available"
    assert any("IPv6" in warning and "not" in warning for warning in result.warnings)


def test_missing_aaaa_response_is_unavailable_without_blocking_pinned_ipv4(net):
    net.fail_dns.add("AAAA")
    result = probe(net)
    assert result.checks["dns_aaaa"].status == "unavailable"
    assert net.connections == [("8.8.8.8", 443)]
    assert result.checks["http"].status == "available"
    assert "secret" not in repr(result)


def test_missing_a_response_blocks_connection(net):
    net.fail_dns.add("A")
    result = probe(net)
    assert result.checks["dns_a"].status == "unavailable"
    assert result.checks["http"].status == "unavailable"
    assert not net.connections
    assert not result.findings


def test_single_a_resolution_cannot_rebind(net, monkeypatch):
    original = net.query

    def query(request, server, **kwargs):
        response = original(request, server, **kwargs)
        if net.dns_calls[-1] == "A":
            net.records["A"] = ["127.0.0.1"]
        return response

    monkeypatch.setattr(p.dns.query, "udp", query)
    probe(net)
    assert net.dns_calls.count("A") == 1
    assert net.connections == [("8.8.8.8", 443)]


def test_dns_alias_is_unavailable_without_querying_alias(net, monkeypatch):
    original = net.query

    def query(request, server, **kwargs):
        response = original(request, server, **kwargs)
        if net.dns_calls[-1] == "A":
            response.answer = [dns.rrset.from_text("example.com.", 60, "IN", "CNAME", "evil.com.")]
        return response

    monkeypatch.setattr(p.dns.query, "udp", query)
    result = probe(net)
    assert result.checks["dns_a"].status == "unavailable"
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]
    assert not net.connections


def _replace_answer(net, monkeypatch, kind, records, authority=()):
    original = net.query

    def query(request, server, **kwargs):
        response = original(request, server, **kwargs)
        if net.dns_calls[-1] == kind:
            response.answer = [dns.rrset.from_text(*record) for record in records]
            response.authority = [dns.rrset.from_text(*record) for record in authority]
        return response

    monkeypatch.setattr(p.dns.query, "udp", query)


def _rr(name, kind, *values):
    return (name, 60, "IN", kind, *values)


def test_complete_multihop_cname_uses_only_validated_pinned_ipv4(net, monkeypatch):
    _replace_answer(
        net,
        monkeypatch,
        "A",
        [
            _rr("edge.other.com.", "A", "8.8.8.8", "1.1.1.1"),
            _rr("alias.other.com.", "CNAME", "edge.other.com."),
            _rr("example.com.", "CNAME", "alias.other.com."),
            _rr("unrelated.other.com.", "A", "127.0.0.1"),
        ],
    )
    result = probe(net)
    assert result.checks["dns_a"].value == {"count": 2}
    assert result.checks["http"].status == "available"
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]
    assert net.connections == [("8.8.8.8", 443)]
    assert "other.com" not in repr(result)


@pytest.mark.parametrize(
    "records",
    [
        [_rr("example.com.", "CNAME", "alias.other.com.")],
        [
            _rr("example.com.", "CNAME", "alias.other.com."),
            _rr("alias.other.com.", "CNAME", "example.com."),
        ],
        [
            _rr("example.com.", "CNAME", "first.other.com."),
            _rr("example.com.", "CNAME", "second.other.com."),
            _rr("first.other.com.", "A", "8.8.8.8"),
            _rr("second.other.com.", "A", "8.8.8.8"),
        ],
        [
            _rr("example.com.", "CNAME", "alias.other.com."),
            _rr("example.com.", "A", "8.8.8.8"),
            _rr("alias.other.com.", "A", "8.8.8.8"),
        ],
        [
            _rr("example.com.", "CNAME", "alias.other.com."),
            _rr("example.com.", "AAAA", "::1"),
            _rr("alias.other.com.", "A", "8.8.8.8"),
        ],
    ],
)
def test_incomplete_ambiguous_or_cyclic_cname_fails_closed(net, monkeypatch, records):
    _replace_answer(net, monkeypatch, "A", records)
    result = probe(net)
    assert result.checks["dns_a"].status == "unavailable"
    assert result.checks["http"].status == "unavailable"
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]
    assert not net.connections


def test_cname_rejects_mixed_public_and_private_final_a(net, monkeypatch):
    _replace_answer(
        net,
        monkeypatch,
        "A",
        [
            _rr("example.com.", "CNAME", "alias.other.com."),
            _rr("alias.other.com.", "A", "8.8.8.8", "127.0.0.1"),
        ],
    )
    result = probe(net)
    assert result.checks["http"].status == "unavailable"
    assert not net.connections
    assert net.dns_calls.count("A") == 1


def test_wire_decoding_preserves_ambiguous_cname_records(net, monkeypatch):
    original = net.query

    def query(request, server, **kwargs):
        response = original(request, server, **kwargs)
        if net.dns_calls[-1] == "A":
            response.answer = [
                dns.rrset.from_text(*_rr("example.com.", "CNAME", "first.other.com.")),
                dns.rrset.from_text(*_rr("example.com.", "CNAME", "second.other.com.")),
                dns.rrset.from_text(*_rr("first.other.com.", "A", "8.8.8.8")),
                dns.rrset.from_text(*_rr("second.other.com.", "A", "8.8.8.8")),
            ]
            response = dns.message.from_wire(
                response.to_wire(), one_rr_per_rrset=kwargs["one_rr_per_rrset"]
            )
        return response

    monkeypatch.setattr(p.dns.query, "udp", query)
    result = probe(net)
    assert result.checks["dns_a"].status == "unavailable"
    assert not net.connections


@pytest.mark.parametrize("hops", [p.MAX_CNAME_HOPS, p.MAX_CNAME_HOPS + 1])
def test_cname_hop_limit(net, monkeypatch, hops):
    names = ["example.com."] + [f"node{i}.other.com." for i in range(hops)]
    records = [_rr(names[i], "CNAME", names[i + 1]) for i in range(hops)]
    records.append(_rr(names[-1], "A", "8.8.8.8"))
    _replace_answer(net, monkeypatch, "A", records)
    result = probe(net)
    assert result.checks["http"].status == (
        "available" if hops == p.MAX_CNAME_HOPS else "unavailable"
    )
    assert len(net.connections) == (1 if hops == p.MAX_CNAME_HOPS else 0)


@pytest.mark.parametrize("kind", ["AAAA", "CAA"])
def test_incomplete_non_a_alias_is_unavailable_and_blocks_connection(net, monkeypatch, kind):
    _replace_answer(net, monkeypatch, kind, [_rr("example.com.", "CNAME", "alias.other.com.")])
    result = probe(net)
    assert result.checks["dns_" + kind.lower()].status == "unavailable"
    assert not net.connections


@pytest.mark.parametrize(
    ("kind", "value"),
    [("AAAA", "64:ff9b::808:808"), ("CAA", '0 issue "ca.other.com"')],
)
def test_non_a_alias_records_are_observed_without_contacting_alias(net, monkeypatch, kind, value):
    _replace_answer(
        net,
        monkeypatch,
        kind,
        [
            _rr("example.com.", "CNAME", "alias.other.com."),
            _rr("alias.other.com.", kind, value),
        ],
    )
    result = probe(net)
    assert result.checks["dns_" + kind.lower()].value == {"count": 1}
    assert net.connections == [("8.8.8.8", 443)]
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]


@pytest.mark.parametrize("kind", ["AAAA", "CAA"])
def test_cname_negative_soa_is_complete_without_extra_queries(net, monkeypatch, kind):
    _replace_answer(
        net,
        monkeypatch,
        kind,
        [_rr("example.com.", "CNAME", "alias.other.com.")],
        [_rr("other.com.", "SOA", "ns.other.com. hostmaster.other.com. 1 2 3 4 5")],
    )
    result = probe(net)
    assert result.checks["dns_" + kind.lower()].value == {"count": 0}
    assert net.connections == [("8.8.8.8", 443)]
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]


def test_unrelated_negative_soa_does_not_complete_alias(net, monkeypatch):
    _replace_answer(
        net,
        monkeypatch,
        "AAAA",
        [_rr("example.com.", "CNAME", "alias.other.com.")],
        [_rr("unrelated.com.", "SOA", "ns.unrelated.com. hostmaster.unrelated.com. 1 2 3 4 5")],
    )
    result = probe(net)
    assert result.checks["dns_aaaa"].status == "unavailable"
    assert not net.connections


def test_domain_only_dns_and_no_web(net):
    result = probe(net, kind="domain", scheme="", port=None, path_scope="")
    assert net.dns_calls == ["A", "AAAA", "CAA", "TXT", "DMARC"]
    assert not net.connections
    assert result.checks["http"].status == "skipped"


def test_http_no_tls_and_correct_nonstandard_host_header(net):
    result = probe(net, scheme="http", port=8080)
    assert result.checks["tls"].status == "skipped"
    assert b"Host: example.com:8080\r\n" in net.requests[0]


def test_connection_error_does_not_report_missing_headers(net):
    net.connect_error = True
    result = probe(net)
    assert result.checks["http"].status == "unavailable"
    assert result.checks["security_headers"].status == "unavailable"
    assert not result.findings
    assert "private connection error" not in repr(result)


def test_tls_verification_failure_never_reports_success(net, monkeypatch):
    class FailedContext:
        def load_default_certs(self):
            pass

        def wrap_bio(self, incoming, outgoing, server_hostname):
            raise p.ssl.SSLCertVerificationError("sensitive certificate details")

    monkeypatch.setattr(p.ssl, "SSLContext", lambda protocol: FailedContext())
    result = probe(net)
    assert result.checks["tls"].status == "unavailable"
    assert result.checks["http"].status == "unavailable"
    assert not result.findings
    assert "sensitive" not in repr(result)


def test_tls_context_requires_certificate_and_hostname(net, monkeypatch):
    observed = []

    def context(protocol):
        actual = net.real_context(protocol)
        observed.append((actual.check_hostname, actual.verify_mode, actual.keylog_filename))
        return net.context(protocol)

    monkeypatch.setattr(p.ssl, "SSLContext", context)
    probe(net)
    assert observed == [(True, p.ssl.CERT_REQUIRED, None)]


def test_tls_handshake_is_bounded_by_wire_bytes(net, monkeypatch):
    class EndlessHandshake:
        def do_handshake(self):
            raise p.ssl.SSLWantReadError()

    class Context:
        def load_default_certs(self):
            pass

        def wrap_bio(self, incoming, outgoing, server_hostname):
            return EndlessHandshake()

    net.responses = [b"x" * (p.MAX_CONNECTION_BYTES + 100)]
    monkeypatch.setattr(p.ssl, "SSLContext", lambda protocol: Context())
    result = probe(net)
    assert result.checks["tls"].status == "unavailable"
    assert len(net.sockets[0].response) == 100
    assert not net.requests


def test_read_timeout_does_not_report_missing_headers(net, monkeypatch):
    original = net.socket

    def create_socket(*args):
        sock = original(*args)
        sock.recv = Mock(side_effect=TimeoutError("secret"))
        return sock

    monkeypatch.setattr(p.socket, "socket", create_socket)
    result = probe(net)
    assert result.checks["http"].status == "unavailable"
    assert result.checks["cookies"].status == "unavailable"
    assert not result.findings
    assert "secret" not in repr(result)


@pytest.mark.parametrize(
    "response",
    [
        b"HTTP/1.1 200 OK\r\nX: " + b"a" * p.MAX_HEADER_BYTES,
        b"HTTP/1.1 200 OK\r\nbad\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: incomplete",
    ],
)
def test_unusable_response_does_not_create_false_absence(net, response):
    net.responses = [response]
    result = probe(net)
    assert result.checks["http"].status == "unavailable"
    assert not result.findings


@pytest.mark.parametrize("fail_at", [1, 2, 3, 4, 5])
@pytest.mark.parametrize("when", ["enter", "exit"])
def test_guard_exceptions_propagate_without_later_network(net, fail_at, when):
    @contextmanager
    def authorize():
        if when == "enter" and net.guards + 1 == fail_at:
            raise OSError("revoked")
        with net.authorize():
            if when == "exit" and net.guards == fail_at:
                net.exit_error = True
            yield

    with pytest.raises(OSError, match="revoked"):
        probe(net, path_scope="/", authorize=authorize)
    assert len(net.dns_calls) + len(net.connections) == fail_at - (when == "enter")
    assert all(sock.closed for sock in net.sockets)


def test_deadline_prevents_network_after_authorization(net, monkeypatch):
    clock = [0]
    monkeypatch.setattr(p.time, "monotonic", lambda: clock[0])

    @contextmanager
    def authorize():
        with net.authorize():
            clock[0] = 100
            yield

    result = probe(net, authorize=authorize)
    assert not net.dns_calls and not net.connections
    assert result.checks["dns_a"].status == "unavailable"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"host": "127.0.0.1"},
        {"path_scope": "/app/%2e%2e"},
        {"path_scope": "/app/../private"},
        {"scheme": "https://evil.com"},
        {"port": True},
        {"kind": "domain"},
    ],
)
def test_invalid_target_fails_before_network(net, kwargs):
    with pytest.raises(ValueError):
        probe(net, **kwargs)
    assert net.guards == 0
    assert not net.dns_calls and not net.connections
