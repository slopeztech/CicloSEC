"""Constrained Nmap invocation and normalization of one TCP port."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ciclosec.assets.ip_targets import validate_address
from ciclosec.scanners.process import ScannerExecutionError, run_process

_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+:/()-]*\Z")


@dataclass(frozen=True)
class TCPObservation:
    port: int
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    detection: str = ""
    scanner_version: str = ""


def _text(value: str | None, limit: int) -> str:
    if not value:
        return ""
    value = value.strip()
    return value[:limit] if len(value) <= limit and _VALUE.fullmatch(value) else ""


def parse_nmap_xml(data: bytes, *, address: str, port: int) -> TCPObservation:
    if b"<!ENTITY" in data.upper():
        raise ScannerExecutionError("Nmap output contains unsupported XML entities")
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise ScannerExecutionError("Nmap returned invalid XML") from None
    hosts = root.findall("host")
    if root.tag != "nmaprun" or len(hosts) != 1:
        raise ScannerExecutionError("Nmap did not report the expected host")
    addresses = [
        item.get("addr") for item in hosts[0].findall("address")
        if item.get("addrtype") in ("ipv4", "ipv6")
    ]
    try:
        matches = len(addresses) == 1 and ipaddress.ip_address(
            addresses[0] or ""
        ) == ipaddress.ip_address(address)
    except ValueError:
        matches = False
    if not matches:
        raise ScannerExecutionError("Nmap returned an unexpected host")
    ports = hosts[0].findall("./ports/port")
    extra = hosts[0].findall("./ports/extraports")
    if not ports and len(extra) == 1 and extra[0].get("count") == "1":
        extra_state = extra[0].get("state", "")
        if extra_state in ("closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"):
            return TCPObservation(
                port=port, state=extra_state, scanner_version=_text(root.get("version"), 80)
            )
    if len(ports) != 1 or ports[0].get("protocol") != "tcp" or ports[0].get("portid") != str(port):
        raise ScannerExecutionError("Nmap did not report the requested TCP port")
    state = ports[0].find("state")
    state_name = state.get("state", "") if state is not None else ""
    if state_name not in (
        "open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered",
    ):
        raise ScannerExecutionError("Nmap returned an unsupported TCP state")
    service = ports[0].find("service")
    if service is None or state_name != "open":
        return TCPObservation(
            port=port, state=state_name, scanner_version=_text(root.get("version"), 80)
        )
    method = service.get("method", "")
    return TCPObservation(
        port=port, state=state_name,
        service=_text(service.get("name"), 80),
        product=_text(service.get("product"), 128) if method == "probed" else "",
        version=_text(service.get("version"), 80) if method == "probed" else "",
        detection=method if method in ("probed", "table") else "",
        scanner_version=_text(root.get("version"), 80),
    )


def scan_tcp_port(
    *, address: str, port: int, timeout_seconds: int, cancel_check: Callable[[], bool]
) -> TCPObservation:
    address = validate_address(address)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ScannerExecutionError("Invalid TCP port")
    args = [
        "nmap", "-sT", "-Pn", "-n", "-sV", "--version-light",
        "--max-retries", "0", "--max-rate", "1", "--max-parallelism", "1",
        "--host-timeout", f"{timeout_seconds}s", "-p", str(port), "-oX", "-",
    ]
    if ipaddress.ip_address(address).version == 6:
        args.append("-6")
    args.append(address)
    result = run_process(
        args, cwd=Path.cwd(), timeout_seconds=timeout_seconds, max_output_bytes=65536,
        cancel_check=cancel_check,
    )
    return parse_nmap_xml(result.stdout, address=address, port=port)
