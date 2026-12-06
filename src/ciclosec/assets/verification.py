"""Standalone ownership challenges; networking is deliberately fail-closed."""

import ipaddress
import re
import secrets
import socket
import ssl
import time
import unicodedata

import dns.exception
import dns.resolver


class VerificationError(Exception):
    """A challenge could not be safely performed or interpreted."""


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,256}\Z")
_PATH = re.compile(r"/[A-Za-z0-9._~/-]*\Z")
_LOCAL_SUFFIXES = {
    "local",
    "localhost",
    "localdomain",
    "internal",
    "intranet",
    "private",
    "corp",
    "lan",
    "home",
    "test",
    "invalid",
    "example",
    "onion",
    "alt",
    "arpa",
}
_DNS_TIMEOUT = 5.0
_HTTPS_TIMEOUT = 10.0
_MAX_HEADERS = 16384
_MAX_BODY = 4096
_SPECIAL_IPV4 = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)


def normalize_host(host: str) -> str:
    if (
        not isinstance(host, str)
        or not host
        or any(unicodedata.category(c)[0] in {"C", "Z"} for c in host)
    ):
        raise ValueError("Invalid host")
    if any(c in host for c in "/\\:@?#%[]\u3002\uff0e\uff61"):
        raise ValueError("Invalid host")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
        if ascii_host.endswith("."):
            ascii_host = ascii_host[:-1]
        labels = ascii_host.split(".")
        if (
            len(ascii_host) > 253
            or len(labels) < 2
            or any(not _LABEL.fullmatch(label) for label in labels)
            or labels[-1] in _LOCAL_SUFFIXES
            or labels[-1].isdigit()
        ):
            raise ValueError("Invalid host")
        # Reject malformed A-labels rather than passing them on as ordinary ASCII.
        for label in labels:
            if label.startswith("xn--"):
                if label.encode("ascii").decode("idna").encode("idna").decode("ascii") != label:
                    raise ValueError("Invalid host")
        try:
            ipaddress.ip_address(ascii_host)
        except ValueError:
            pass
        else:
            raise ValueError("IP literals are not permitted")
    except (UnicodeError, ValueError):
        raise ValueError("Invalid host") from None
    return ascii_host


def normalize_path_scope(path: str) -> str:
    if not isinstance(path, str) or not _PATH.fullmatch(path):
        raise ValueError("Invalid path scope")
    if "//" in path or any(part in {".", ".."} for part in path.split("/")):
        raise ValueError("Invalid path scope")
    return path.rstrip("/") or "/"


def generate_challenge() -> str:
    return secrets.token_urlsafe(32)


def _validate_token(token: str) -> None:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise ValueError("Invalid challenge")


def _resolve(name: str, record_type: str, lifetime: float) -> dns.resolver.Answer:
    try:
        return dns.resolver.resolve(name + ".", record_type, search=False, lifetime=lifetime)
    except (dns.exception.DNSException, OSError, ValueError):
        raise VerificationError("DNS lookup failed") from None


def verify_dns_txt(host: str, token: str) -> bool:
    host = normalize_host(host)
    _validate_token(token)
    answer = _resolve("_ciclosec-verification." + host, "TXT", _DNS_TIMEOUT)
    try:
        records = [b"".join(record.strings) for record in answer]
    except (AttributeError, TypeError, ValueError):
        raise VerificationError("Invalid DNS TXT response") from None
    if not records:
        raise VerificationError("Invalid DNS TXT response")
    return any(secrets.compare_digest(record, token.encode("ascii")) for record in records)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise VerificationError("HTTPS verification timed out")
    return remaining


def _public_ipv4(answer: dns.resolver.Answer) -> str:
    addresses = []
    try:
        for record in answer:
            address = ipaddress.ip_address(record.address)
            if (
                not isinstance(address, ipaddress.IPv4Address)
                or not address.is_global
                or address.is_reserved
                or any(address in network for network in _SPECIAL_IPV4)
            ):
                raise VerificationError("DNS returned a non-public address")
            addresses.append(str(address))
    except (AttributeError, TypeError, ValueError):
        raise VerificationError("Invalid or non-public DNS address") from None
    if not addresses:
        raise VerificationError("DNS returned no usable address")
    return addresses[0]


def _receive(sock: ssl.SSLSocket, deadline: float, limit: int) -> bytes:
    sock.settimeout(_remaining(deadline))
    return sock.recv(limit)


def _read_response(sock: ssl.SSLSocket, deadline: float) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = _receive(sock, deadline, min(4096, _MAX_HEADERS + 4 - len(data)))
        if not chunk:
            raise VerificationError("Incomplete HTTPS response")
        data += chunk
        if len(data) > _MAX_HEADERS and b"\r\n\r\n" not in data:
            raise VerificationError("HTTPS headers too large")
    header, body = data.split(b"\r\n\r\n", 1)
    if len(header) > _MAX_HEADERS:
        raise VerificationError("HTTPS headers too large")
    lines = header.split(b"\r\n")
    if not re.fullmatch(rb"HTTP/1\.[01] 200(?: [\x20-\x7e]*)?", lines[0]):
        raise VerificationError("HTTPS response status is not 200")
    headers: dict[bytes, list[bytes]] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if not separator or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise VerificationError("Invalid HTTPS headers")
        if any(c < 32 and c != 9 or c == 127 for c in value):
            raise VerificationError("Invalid HTTPS headers")
        headers.setdefault(name.lower(), []).append(value.strip())
    if b"transfer-encoding" in headers or any(
        value.lower() != b"identity" for value in headers.get(b"content-encoding", [])
    ):
        raise VerificationError("Unsupported HTTPS response encoding")
    lengths = headers.get(b"content-length", [])
    if len(lengths) > 1 or (lengths and not re.fullmatch(rb"[0-9]{1,10}", lengths[0])):
        raise VerificationError("Invalid HTTPS content length")
    length = int(lengths[0]) if lengths else None
    if length is not None and length > _MAX_BODY:
        raise VerificationError("HTTPS response too large")
    if len(body) > _MAX_BODY or (length is not None and len(body) > length):
        raise VerificationError("HTTPS response too large or malformed")
    while length is None or len(body) < length:
        chunk = _receive(sock, deadline, min(4096, _MAX_BODY + 1 - len(body)))
        if not chunk:
            if length is not None:
                raise VerificationError("Incomplete HTTPS response")
            break
        body += chunk
        if len(body) > _MAX_BODY or (length is not None and len(body) > length):
            raise VerificationError("HTTPS response too large or malformed")
    return body


def verify_https_file(host: str, token: str) -> bool:
    host = normalize_host(host)
    _validate_token(token)
    deadline = time.monotonic() + _HTTPS_TIMEOUT
    address = _public_ipv4(_resolve(host, "A", min(_DNS_TIMEOUT, _remaining(deadline))))
    request = (
        "GET /.well-known/ciclosec-verification.txt HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    try:
        context = ssl.create_default_context()
        context.keylog_filename = None  # type: ignore[assignment]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(_remaining(deadline))
            raw.connect((address, 443))
            raw.settimeout(_remaining(deadline))
            with context.wrap_socket(raw, server_hostname=host) as tls:
                tls.settimeout(_remaining(deadline))
                tls.sendall(request)
                body = _read_response(tls, deadline)
    except (OSError, ssl.SSLError, ValueError):
        raise VerificationError("HTTPS verification failed") from None
    return secrets.compare_digest(body, token.encode("ascii"))
