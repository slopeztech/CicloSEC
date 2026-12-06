"""Bounded, read-only DNS and web posture probes.

``probe_target`` performs at most five single-packet DNS queries and two GETs.
The network deadline is 12 seconds, DNS queries have a 3-second sublimit, TCP
is capped at 131072 bytes per connection (including TLS), and HTTP headers at
8192 bytes and 100 lines. A DNS UDP response is bounded by the UDP packet size.
Waiting for the caller's guard, local resolver configuration, or OS certificate
store is not preemptible; the caller must bound those operations independently.
Each GET holds one guard through connection, TLS, request and socket close.
Redirects are never followed, application bodies are never read, and raw DNS
records, headers, cookie names/values, URLs and errors are never returned.
CNAME chains are followed only within each response, at most eight hops; the
sole network destination is the validated, pinned IPv4 address from the A answer.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from collections.abc import Callable
from contextlib import AbstractContextManager as ContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

from ciclosec.assets.verification import (
    VerificationError,
    _public_ipv4,
    normalize_host,
    normalize_path_scope,
)

Status = Literal["available", "unavailable", "skipped"]
TOTAL_SECONDS = 12.0
DNS_SECONDS = 3.0
MAX_HEADER_BYTES = 8192
MAX_HEADER_LINES = 100
MAX_CONNECTION_BYTES = 131072
MAX_CNAME_HOPS = 8
SECURITY_PATH = "/.well-known/security.txt"
SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)


@dataclass(frozen=True)
class ProbeCheck:
    """A check's status and bounded, non-sensitive structured observations.

    An unavailable or skipped check has no value; absence is only reported
    after the corresponding response has actually been examined.
    """

    status: Status
    value: object = None


@dataclass(frozen=True)
class ProbeFinding:
    """Descriptive observation, not an assertion of exploitability."""

    code: str
    description: str


@dataclass
class ProbeResult:
    """Probe output: named checks, descriptive findings, and safe warnings.

    Checks are ``ProbeCheck`` instances with status available/unavailable/skipped.
    Values contain only predefined booleans, counts, status codes, TLS metadata,
    or a safe redirect classification. No raw target response data is returned.
    """

    checks: dict[str, ProbeCheck] = field(default_factory=dict)
    findings: list[ProbeFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class _ProbeError(Exception):
    pass


class _AliasError(_ProbeError):
    pass


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _ProbeError("deadline")
    return remaining


def _in_scope(path: str, scope: str) -> bool:
    return scope == "/" or path == scope or path.startswith(scope + "/")


def _redirect_scope(location: str, scheme: str, host: str, port: int, path: str, scope: str) -> str:
    """Return only a conservative classification, never the supplied location."""
    try:
        if not location or any(ord(char) < 33 or ord(char) > 126 for char in location):
            return "unknown"
        if "\\" in location or "%" in location:
            return "unknown"
        target = urlsplit(urljoin(f"{scheme}://{host}:{port}{path}", location))
        if target.username is not None or target.password is not None:
            return "unknown"
        target_port = target.port
        if target_port is None:
            target_port = 443 if target.scheme == "https" else 80
        if (
            scheme == "http"
            and target.scheme == "https"
            and target.hostname == host
            and target_port == 443
        ):
            return "https_upgrade"
        if (target.scheme, target.hostname, target_port) != (scheme, host, port):
            return "different_origin"
        normalized = normalize_path_scope(target.path or "/")
        return "in_scope" if _in_scope(normalized, scope) else "out_of_scope"
    except ValueError:
        return "unknown"


def _dns_server() -> str:
    # Do not resolve a DNS server name or use a DoH/proxy transport.
    servers = dns.resolver.get_default_resolver().nameservers
    if not servers:
        raise _ProbeError("no resolver")
    try:
        return str(ipaddress.ip_address(servers[0]))
    except (TypeError, ValueError):
        raise _ProbeError("invalid resolver") from None


def _query(
    host: str, record_type: str, server: str, deadline: float, *, allow_nxdomain: bool = False
) -> list:
    request = dns.message.make_query(host + ".", record_type, use_edns=False)
    response = dns.query.udp(
        request,
        server,
        timeout=min(DNS_SECONDS, _remaining(deadline)),
        raise_on_truncation=True,
        one_rr_per_rrset=True,
    )
    if response.flags & dns.flags.TC:
        raise _ProbeError("DNS response")
    question = request.question[0]
    if response.rcode() == dns.rcode.NXDOMAIN and allow_nxdomain and not response.answer:
        if any(
            rrset.rdtype == dns.rdatatype.SOA
            and rrset.rdclass == question.rdclass
            and len(rrset) > 0
            and question.name.is_subdomain(rrset.name)
            for rrset in response.authority
        ):
            return []
    if response.rcode() != dns.rcode.NOERROR:
        raise _ProbeError("DNS response")
    current = question.name
    visited = set()
    hops = 0
    while True:
        if current in visited:
            raise _AliasError("DNS alias cycle")
        visited.add(current)
        aliases = []
        records = []
        other_data = False
        for rrset in response.answer:
            if rrset.name != current:
                continue
            if rrset.rdtype not in (dns.rdatatype.CNAME, question.rdtype):
                if rrset.rdtype not in (
                    dns.rdatatype.RRSIG,
                    dns.rdatatype.NSEC,
                    dns.rdatatype.NSEC3,
                ):
                    other_data = True
                continue
            if rrset.rdclass != question.rdclass:
                raise _AliasError("DNS answer class")
            if rrset.rdtype == dns.rdatatype.CNAME:
                aliases.extend(rrset)
            else:
                records.extend(rrset)
        if not aliases:
            if hops and not records:
                negative = any(
                    rrset.rdtype == dns.rdatatype.SOA
                    and rrset.rdclass == question.rdclass
                    and len(rrset) > 0
                    and current.is_subdomain(rrset.name)
                    for rrset in response.authority
                )
                if not negative:
                    raise _AliasError("incomplete DNS alias")
            return records
        if len(aliases) != 1 or records or other_data or hops >= MAX_CNAME_HOPS:
            raise _AliasError("ambiguous or excessive DNS alias")
        current = aliases[0].target
        if not current.is_absolute():
            raise _AliasError("invalid DNS alias")
        hops += 1


class _Wire:
    """Limit total TCP bytes, including the TLS handshake and ciphertext."""

    def __init__(self, sock: socket.socket, deadline: float):
        self.sock = sock
        self.deadline = deadline
        self.used = 0

    def sendall(self, data: bytes) -> None:
        if self.used + len(data) > MAX_CONNECTION_BYTES:
            raise _ProbeError("connection byte limit")
        self.sock.settimeout(_remaining(self.deadline))
        self.sock.sendall(data)
        self.used += len(data)

    def recv(self, size: int) -> bytes:
        left = MAX_CONNECTION_BYTES - self.used
        if left <= 0:
            raise _ProbeError("connection byte limit")
        self.sock.settimeout(_remaining(self.deadline))
        data = self.sock.recv(min(size, left))
        self.used += len(data)
        return data

    def settimeout(self, timeout: float) -> None:
        self.sock.settimeout(timeout)


class _TLSStream:
    """Run verified TLS over a byte-counted socket rather than an unbounded SSL socket."""

    def __init__(self, wire: _Wire, host: str):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        self.wire = wire
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=host)
        self._perform(self.tls.do_handshake)

    def _flush(self) -> None:
        while self.outgoing.pending:
            self.wire.sendall(self.outgoing.read(min(self.outgoing.pending, 4096)))

    def _perform(self, operation: Callable[[], object]) -> object:
        while True:
            _remaining(self.wire.deadline)
            try:
                value = operation()
            except ssl.SSLWantReadError:
                self._flush()
                data = self.wire.recv(4096)
                if not data:
                    raise _ProbeError("incomplete TLS response") from None
                self.incoming.write(data)
            except ssl.SSLWantWriteError:
                self._flush()
            else:
                self._flush()
                return value

    def sendall(self, data: bytes) -> None:
        offset = 0
        while offset < len(data):
            written = self._perform(lambda chunk=data[offset:]: self.tls.write(chunk))
            if not isinstance(written, int) or written <= 0:
                raise _ProbeError("incomplete TLS write")
            offset += written

    def recv(self, size: int) -> bytes:
        data = self._perform(lambda: self.tls.read(size))
        if not isinstance(data, bytes):
            raise _ProbeError("invalid TLS response")
        return data

    def settimeout(self, timeout: float) -> None:
        self.wire.settimeout(timeout)


def _headers(sock: _Wire | _TLSStream, deadline: float) -> tuple[int, dict[bytes, list[bytes]]]:
    # One byte per read prevents accidentally consuming even one byte of a body.
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        if len(data) >= MAX_HEADER_BYTES:
            raise _ProbeError("headers too large")
        sock.settimeout(_remaining(deadline))
        byte = sock.recv(1)
        if not byte:
            raise _ProbeError("incomplete response")
        data.extend(byte)
    lines = bytes(data[:-4]).split(b"\r\n")
    if len(lines) > MAX_HEADER_LINES:
        raise _ProbeError("too many headers")
    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [\x20-\x7e]*)?", lines[0])
    if not match:
        raise _ProbeError("invalid status")
    status = int(match.group(1))
    if status < 200:
        raise _ProbeError("interim response")
    headers: dict[bytes, list[bytes]] = {}
    allowed = {name.encode("ascii") for name in SECURITY_HEADERS} | {b"set-cookie", b"location"}
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if (
            not separator
            or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
            or any(c < 32 and c != 9 or c == 127 for c in value)
        ):
            raise _ProbeError("invalid headers")
        name = name.lower()
        if name in allowed:
            headers.setdefault(name, []).append(value.strip())
    return status, headers


def _cookie_summary(values: list[bytes]) -> dict[str, int]:
    summary = {"total": len(values), "secure": 0, "http_only": 0, "same_site": 0}
    for value in values:
        attributes = set()
        for part in value.split(b";")[1:]:
            key, _, attr_value = part.strip().partition(b"=")
            key = key.strip().lower()
            if key in (b"secure", b"httponly"):
                attributes.add(key)
            elif key == b"samesite" and attr_value.strip().lower() in (b"strict", b"lax", b"none"):
                attributes.add(key)
        summary["secure"] += b"secure" in attributes
        summary["http_only"] += b"httponly" in attributes
        summary["same_site"] += b"samesite" in attributes
    return summary


def _tls_info(tls: ssl.SSLObject) -> dict[str, object]:
    cert = tls.getpeercert()
    expiry = cert.get("notAfter")
    version = tls.version()
    if not expiry or version not in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
        raise _ProbeError("missing TLS metadata")
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), tz=UTC)
    return {
        "verified": True,
        "expires_at": expires.isoformat(),
        "remaining_seconds": max(0, int((expires - datetime.now(UTC)).total_seconds())),
        "negotiated_version": version,
    }


def _request(
    result: ProbeResult,
    *,
    address: str,
    host: str,
    scheme: str,
    port: int,
    path: str,
    scope: str,
    deadline: float,
    authorize: Callable[[], ContextManager[None]],
    primary: bool,
) -> None:
    check_name = "http" if primary else "security_txt"
    # One guard covers the entire connection and request; the socket is closed
    # before the guard releases the caller's lock, even on failure.
    with authorize():
        sock = None
        try:
            _remaining(deadline)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(_remaining(deadline))
            sock.connect((address, port))
            stream: _Wire | _TLSStream = _Wire(sock, deadline)
            if scheme == "https":
                stream = _TLSStream(stream, host)
                if primary:
                    result.checks["tls"] = ProbeCheck("available", _tls_info(stream.tls))
            _remaining(deadline)
            authority = host if port == (443 if scheme == "https" else 80) else f"{host}:{port}"
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n"
                "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            stream.settimeout(_remaining(deadline))
            stream.sendall(request)
            status, headers = _headers(stream, deadline)
            if primary:
                result.checks["http"] = ProbeCheck("available", {"status": status})
                result.checks["security_headers"] = ProbeCheck(
                    "available",
                    {name: name.encode("ascii") in headers for name in SECURITY_HEADERS},
                )
                result.checks["cookies"] = ProbeCheck(
                    "available", _cookie_summary(headers.get(b"set-cookie", []))
                )
                locations = headers.get(b"location", [])
                if 300 <= status < 400:
                    classification = (
                        _redirect_scope(
                            locations[0].decode("ascii"), scheme, host, port, path, scope
                        )
                        if len(locations) == 1 and locations[0].isascii()
                        else "unknown"
                    )
                    result.checks["redirect"] = ProbeCheck("available", classification)
                else:
                    result.checks["redirect"] = ProbeCheck("skipped")
            else:
                result.checks[check_name] = ProbeCheck("available", {"status": status})
        except (OSError, ValueError, OverflowError, _ProbeError):
            return
        finally:
            if sock is not None:
                sock.close()


def probe_target(
    *,
    kind: str,
    host: str,
    scheme: str,
    port: int | None,
    path_scope: str,
    authorize: Callable[[], ContextManager[None]],
) -> ProbeResult:
    """Probe a registered domain or web service; authorization errors propagate.

    Domain inputs require empty scheme/path and no port. A web service requires
    http/https, a numeric port, and a normalized absolute path scope. Invalid
    inputs raise ValueError before any network operation.
    """
    host = normalize_host(host)
    if kind == "domain":
        if scheme or port is not None or path_scope:
            raise ValueError("Invalid domain target")
    elif kind == "web_service":
        if scheme not in ("http", "https") or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid web service target")
        if not isinstance(path_scope, str) or len(path_scope) > 1024:
            raise ValueError("Invalid path scope")
        path_scope = normalize_path_scope(path_scope)
    else:
        raise ValueError("Invalid target kind")
    if not callable(authorize):
        raise ValueError("Invalid authorization callback")

    result = ProbeResult()
    for name in ("dns_a", "dns_aaaa", "dns_caa", "dns_spf", "dns_dmarc"):
        result.checks[name] = ProbeCheck("unavailable")
    for name in ("tls", "http", "security_headers", "cookies", "redirect", "security_txt"):
        result.checks[name] = ProbeCheck("skipped" if kind == "domain" else "unavailable")
    result.warnings.append(
        "DNS relies on the configured resolver; DNSSEC is not independently verified."
    )
    result.warnings.append(
        "CAA is queried only for the registered name; parent policy is not evaluated."
    )
    if kind == "web_service":
        if scheme == "http":
            result.checks["tls"] = ProbeCheck("skipped")
        else:
            result.warnings.append(
                "Only the negotiated TLS version is observed; other versions are not tested."
            )
        if not _in_scope(SECURITY_PATH, path_scope):
            result.checks["security_txt"] = ProbeCheck("skipped")
    deadline = time.monotonic() + TOTAL_SECONDS
    try:
        server = _dns_server()
    except (OSError, ValueError, dns.exception.DNSException, _ProbeError):
        result.warnings.append("DNS resolver unavailable.")
        return result
    answers: dict[str, list] = {}
    alias_error = False
    for record_type in ("A", "AAAA", "CAA"):
        try:
            _remaining(deadline)
        except _ProbeError:
            break
        with authorize():
            try:
                records = _query(host, record_type, server, deadline)
                answers[record_type] = records
                result.checks["dns_" + record_type.lower()] = ProbeCheck(
                    "available", {"count": len(records)}
                )
            except _AliasError:
                alias_error = True
                result.warnings.append(f"DNS {record_type} unavailable or ambiguous.")
            except (OSError, ValueError, dns.exception.DNSException, _ProbeError):
                result.warnings.append(f"DNS {record_type} unavailable or ambiguous.")
    for name, query_host, pattern in (
        ("dns_spf", host, rb"^v=spf1(?:\s|$)"),
        ("dns_dmarc", "_dmarc." + host, rb"^v=dmarc1(?:\s*;|\s*$)"),
    ):
        try:
            _remaining(deadline)
        except _ProbeError:
            break
        with authorize():
            try:
                records = _query(query_host, "TXT", server, deadline, allow_nxdomain=True)
                count = sum(
                    1 for record in records
                    if re.match(pattern, b"".join(record.strings), flags=re.IGNORECASE)
                )
                result.checks[name] = ProbeCheck("available", {"count": count})
            except (OSError, ValueError, dns.exception.DNSException, _ProbeError):
                result.warnings.append(f"DNS {name[4:].upper()} unavailable or ambiguous.")
    if kind == "domain":
        return result
    if answers.get("AAAA"):
        result.warnings.append("IPv6 addresses are not validated or contacted; only IPv4 is used.")
    try:
        if alias_error:
            raise VerificationError("Ambiguous DNS alias")
        if "A" not in answers:
            raise VerificationError("IPv4 address coverage unavailable")
        address = _public_ipv4(answers["A"])
    except VerificationError:
        result.warnings.append("No connection: address results are unavailable or unsafe.")
        return result
    assert port is not None
    _request(
        result,
        address=address,
        host=host,
        scheme=scheme,
        port=port,
        path=path_scope,
        scope=path_scope,
        deadline=deadline,
        authorize=authorize,
        primary=True,
    )
    if _in_scope(SECURITY_PATH, path_scope) and SECURITY_PATH != path_scope:
        _request(
            result,
            address=address,
            host=host,
            scheme=scheme,
            port=port,
            path=SECURITY_PATH,
            scope=path_scope,
            deadline=deadline,
            authorize=authorize,
            primary=False,
        )
    elif SECURITY_PATH == path_scope and result.checks["http"].status == "available":
        result.checks["security_txt"] = result.checks["http"]
    if result.checks["http"].status != "available":
        result.warnings.append(
            "HTTP response unavailable; absence of headers or cookies is unknown."
        )
        if scheme == "https" and result.checks["tls"].status == "unavailable":
            result.warnings.append("TLS connection or strict certificate verification unavailable.")
    else:
        observed = result.checks["security_headers"].value
        assert isinstance(observed, dict)
        for name, present in observed.items():
            if not present:
                result.findings.append(
                    ProbeFinding("missing_header", f"Header not observed: {name}.")
                )
        cookies = result.checks["cookies"].value
        assert isinstance(cookies, dict)
        for key in ("secure", "http_only", "same_site"):
            if cookies[key] < cookies["total"]:
                result.findings.append(
                    ProbeFinding("cookie_attribute", f"Some cookies lack the {key} attribute.")
                )
    tls = result.checks["tls"].value
    if isinstance(tls, dict) and tls["remaining_seconds"] < 30 * 24 * 60 * 60:
        result.findings.append(
            ProbeFinding("certificate_expiry", "Certificate expires within 30 days.")
        )
    if result.checks["security_txt"].status == "unavailable":
        result.warnings.append("security.txt response unavailable; presence is unknown.")
    return result
