"""Single-IP scope validation and administrative authorization."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import timedelta
from typing import Any

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.models import Asset, IPAuthorizationEvent, IPTarget
from ciclosec.assets.verification import _SPECIAL_IPV4
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission

IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
IPV6_SPECIAL = tuple(
    ipaddress.ip_network(value)
    for value in ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)
REFERENCE = re.compile(r"[A-Za-z0-9._/-]{1,128}\Z")


def validate_address(value: str) -> str:
    if not isinstance(value, str) or "%" in value or "/" in value:
        raise ValueError("A single public IP address is required.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("A single public IP address is required.") from None
    if (
        not address.is_global
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
    ):
        raise ValueError("Special and non-public addresses are not permitted.")
    if isinstance(address, ipaddress.IPv4Address):
        if any(address in network for network in _SPECIAL_IPV4):
            raise ValueError("Special and non-public addresses are not permitted.")
    elif address not in IPV6_GLOBAL_UNICAST or any(address in net for net in IPV6_SPECIAL):
        raise ValueError("Special and non-public addresses are not permitted.")
    return str(address)


def validate_ip_scope(
    *, address: str, ports: object, max_ports: object, timeout_seconds: object,
    interval_seconds: object, port_delay_seconds: object,
) -> dict[str, Any]:
    address = validate_address(address)
    limits = (
        ("max_ports", max_ports, 65535),
        ("timeout_seconds", timeout_seconds, 86400),
        ("interval_seconds", interval_seconds, 604800),
        ("port_delay_seconds", port_delay_seconds, 3600),
    )
    for name, value, maximum in limits:
        if type(value) is not int or not 1 <= value <= maximum:
            raise ValueError(f"{name} must be between 1 and {maximum}.")
    if not isinstance(max_ports, int):
        raise ValueError("max_ports must be an integer.")
    if (
        not isinstance(ports, list)
        or not ports
        or len(ports) > max_ports
        or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
        or len(set(ports)) != len(ports)
    ):
        raise ValueError("Select distinct TCP ports within the configured maximum.")
    return {
        "address": address, "ports": sorted(ports), "max_ports": max_ports,
        "timeout_seconds": timeout_seconds, "interval_seconds": interval_seconds,
        "port_delay_seconds": port_delay_seconds,
    }


def ip_scope(target: IPTarget) -> dict[str, Any]:
    return {
        "address": target.address,
        "ports": target.ports,
        "max_ports": target.max_ports,
        "timeout_seconds": target.timeout_seconds,
        "interval_seconds": target.interval_seconds,
        "port_delay_seconds": target.port_delay_seconds,
    }


def ip_scan_snapshot(target: IPTarget) -> dict[str, Any]:
    scope = ip_scope(target)
    return {
        "target_id": target.pk,
        "address": target.address,
        "revision": target.source_revision,
        "scope_sha256": hashlib.sha256(
            json.dumps(scope, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "interval_seconds": target.interval_seconds,
        "authorized_at": target.authorized_at.isoformat() if target.authorized_at else None,
        "authorized_until": (
            target.authorized_until.isoformat() if target.authorized_until else None
        ),
    }


def ip_schedule_snapshot(target: IPTarget) -> dict[str, Any]:
    return {"kind": Asset.Kind.IP_ADDRESS, **ip_scope(target), **ip_scan_snapshot(target)}


def _lock_admin(actor: Any) -> None:
    if actor.pk is None or not get_user_model().objects.select_for_update().filter(
        pk=actor.pk, is_active=True, is_superuser=True
    ).exists():
        raise PermissionDenied("An active administrator is required.")


def update_ip_target(
    target: IPTarget, *, values: dict[str, Any], actor_id: int, expected_revision: int
) -> IPTarget:
    with transaction.atomic():
        Asset.objects.select_for_update().get(pk=target.asset_id)
        target = IPTarget.objects.select_for_update().get(pk=target.pk)
        if target.source_revision != expected_revision:
            raise ValueError("The IP scope changed; review it before saving.")
        values = validate_ip_scope(**values)
        changed = [key for key, value in values.items() if getattr(target, key) != value]
        if changed:
            IPAuthorizationEvent.objects.create(
                asset_id=target.asset_id, asset_id_snapshot=target.asset_id, actor_id=actor_id,
                address=target.address, source_revision=target.source_revision,
                outcome="scope_changed", scope=ip_scope(target),
                scope_sha256=ip_scan_snapshot(target)["scope_sha256"],
            )
            for key in changed:
                setattr(target, key, values[key])
            target.source_revision += 1
            target.authorized_at = None
            target.authorized_until = None
            target.authorization_reference = ""
            target.save(update_fields=[
                *changed, "source_revision", "authorized_at", "authorized_until",
                "authorization_reference",
            ])
        return target


def set_ip_authorization(
    *, asset_id: int, actor: Any, reference: str, expected_revision: int, enabled: bool,
    require_mcp_permission: bool = False,
) -> IPTarget:
    if enabled and (not isinstance(reference, str) or not REFERENCE.fullmatch(reference)):
        raise ValueError("Use a non-sensitive authorization reference.")
    with transaction.atomic():
        if require_mcp_permission:
            lock_mcp_permission("allow_target_authorization")
            if not get_effective_config().mcp.enabled:
                raise PermissionDenied("MCP is disabled.")
        _lock_admin(actor)
        if require_mcp_permission and not get_user_model().objects.filter(
            pk=actor.pk, is_active=True, is_staff=True
        ).exists():
            raise PermissionDenied("MCP administrator authorization was revoked.")
        asset = Asset.objects.select_for_update().get(pk=asset_id)
        target = IPTarget.objects.select_for_update().get(asset=asset)
        if asset.kind != Asset.Kind.IP_ADDRESS or target.source_revision != expected_revision:
            raise ValueError("The IP scope changed; review it before authorizing.")
        if enabled:
            validate_ip_scope(
                address=target.address, ports=target.ports, max_ports=target.max_ports,
                timeout_seconds=target.timeout_seconds, interval_seconds=target.interval_seconds,
                port_delay_seconds=target.port_delay_seconds,
            )
            target.authorized_at = timezone.now()
            target.authorized_until = target.authorized_at + timedelta(days=30)
            target.authorization_reference = reference
        else:
            target.authorized_at = None
            target.authorized_until = None
            target.authorization_reference = ""
        target.save(update_fields=["authorized_at", "authorized_until", "authorization_reference"])
        IPAuthorizationEvent.objects.create(
            asset=asset, asset_id_snapshot=asset.pk, actor=actor, address=target.address,
            source_revision=target.source_revision, outcome="authorized" if enabled else "revoked",
            reference=reference if enabled else "", authorized_until=target.authorized_until,
            scope=ip_scope(target), scope_sha256=ip_scan_snapshot(target)["scope_sha256"],
        )
        return target
