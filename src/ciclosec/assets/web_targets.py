"""Web target changes and audited proof-of-control operations."""

from datetime import datetime, timedelta
from typing import Any, Literal

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.utils import timezone

from ciclosec.assets.models import Asset, OpenAPIDocument, WebTarget, WebVerificationEvent
from ciclosec.assets.verification import (
    VerificationError,
    generate_challenge,
    normalize_host,
    normalize_path_scope,
    verify_dns_txt,
    verify_https_file,
)
from ciclosec.common.permissions import lock_active_operator
from ciclosec.common.settings_service import get_effective_config, lock_mcp_permission

CHALLENGE_LIFETIME = timedelta(hours=24)
VERIFICATION_LIFETIME = timedelta(days=30)


def web_scan_snapshot(target: WebTarget) -> dict[str, Any]:
    """Capture the exact authorized scope, proof and uploaded document identity."""
    document = OpenAPIDocument.objects.filter(target=target).only("sha256").first()
    return {
        "target_id": target.pk,
        "kind": target.asset.kind,
        "host": target.host,
        "scheme": target.scheme,
        "port": target.port,
        "path_scope": target.path_scope,
        "revision": target.source_revision,
        "verified_at": target.verified_at.isoformat() if target.verified_at else None,
        "verified_until": target.verified_until.isoformat() if target.verified_until else None,
        "verified_method": target.verified_method,
        "openapi_revision": target.openapi_revision,
        "openapi_sha256": document.sha256 if document else None,
        "openapi_target_revision": document.target_revision if document else None,
    }


def web_schedule_snapshot(target: WebTarget) -> dict[str, Any]:
    return {"kind": target.asset.kind, **web_scan_snapshot(target)}


def validate_web_target(
    *, kind: str, host: str, scheme: str, port: int | None, path_scope: str
) -> dict[str, Any]:
    host = normalize_host(host)
    if kind == Asset.Kind.DOMAIN:
        if scheme or port is not None or path_scope:
            raise ValueError("A domain must not have a scheme, port or path.")
        return {"host": host, "scheme": "", "port": None, "path_scope": ""}
    if kind != Asset.Kind.WEB_SERVICE:
        raise ValueError("Web target details require a domain or web service asset.")
    if scheme not in ("http", "https"):
        raise ValueError("The scheme must be http or https.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("The port must be between 1 and 65535.")
    return {
        "host": host,
        "scheme": scheme,
        "port": port,
        "path_scope": normalize_path_scope(path_scope),
    }


def _event(
    target: WebTarget,
    *,
    actor_id: int,
    outcome: str,
    method: str = "",
    verified_until: datetime | None = None,
    host: str | None = None,
    revision: int | None = None,
) -> None:
    WebVerificationEvent.objects.create(
        asset_id=target.asset_id,
        asset_id_snapshot=target.asset_id,
        actor_id=actor_id,
        host=target.host if host is None else host,
        source_revision=target.source_revision if revision is None else revision,
        method=method,
        outcome=outcome,
        verified_until=verified_until,
    )


def update_web_target(target: WebTarget, *, actor_id: int, values: dict[str, Any]) -> WebTarget:
    """Invalidate proof and pending challenges atomically on any source change."""
    with transaction.atomic():
        Asset.objects.select_for_update().get(pk=target.asset_id)
        target = WebTarget.objects.select_for_update().get(pk=target.pk)
        values = validate_web_target(kind=target.asset.kind, **values)
        changed = [key for key, value in values.items() if getattr(target, key) != value]
        if changed:
            _event(target, actor_id=actor_id, outcome=WebVerificationEvent.Outcome.SOURCE_CHANGED)
            for key in changed:
                setattr(target, key, values[key])
            target.source_revision += 1
            target.challenge = ""
            target.challenge_method = ""
            target.challenge_expires_at = None
            target.verified_at = None
            target.verified_until = None
            target.verified_method = ""
            target.save(
                update_fields=[
                    *changed,
                    "source_revision",
                    "challenge",
                    "challenge_method",
                    "challenge_expires_at",
                    "verified_at",
                    "verified_until",
                    "verified_method",
                ]
            )
        return target


def _lock_web_operator(actor: Any, require_mcp_permission: bool) -> None:
    if require_mcp_permission:
        lock_mcp_permission("allow_target_authorization")
        if not get_effective_config().mcp.enabled:
            raise PermissionDenied("MCP is disabled.")
    lock_active_operator(actor)
    if require_mcp_permission and not get_user_model().objects.filter(
        pk=actor.pk, is_active=True, is_staff=True
    ).exists():
        raise PermissionDenied("MCP operator authorization was revoked.")


def create_web_challenge(
    *, asset_id: int, actor: Any, method: str, require_mcp_permission: bool = False
) -> WebTarget:
    if method not in WebTarget.Method.values:
        raise ValueError("Choose DNS TXT or HTTPS file verification.")
    with transaction.atomic():
        _lock_web_operator(actor, require_mcp_permission)
        Asset.objects.select_for_update().get(pk=asset_id)
        target = WebTarget.objects.select_for_update().get(asset_id=asset_id)
        target.challenge = generate_challenge()
        target.challenge_method = method
        target.challenge_expires_at = timezone.now() + CHALLENGE_LIFETIME
        target.save(update_fields=["challenge", "challenge_method", "challenge_expires_at"])
        _event(
            target,
            actor_id=actor.pk,
            outcome=WebVerificationEvent.Outcome.CHALLENGE,
            method=method,
        )
        return target


def complete_web_verification(
    *, asset_id: int, actor: Any, require_mcp_permission: bool = False
) -> Literal["verified", "mismatch", "unavailable", "stale"]:
    """Check outside the database lock, then compare the exact challenge and source revision."""
    with transaction.atomic():
        _lock_web_operator(actor, require_mcp_permission)
        Asset.objects.select_for_update().get(pk=asset_id)
        target = WebTarget.objects.select_for_update().get(asset_id=asset_id)
        if (
            not target.challenge
            or target.challenge_method not in WebTarget.Method.values
            or target.challenge_expires_at is None
            or target.challenge_expires_at <= timezone.now()
        ):
            _event(target, actor_id=actor.pk, outcome=WebVerificationEvent.Outcome.STALE)
            return "stale"
        target_id = target.pk
        token, method, revision, host = (
            target.challenge,
            target.challenge_method,
            target.source_revision,
            target.host,
        )
    try:
        matched = (
            verify_dns_txt(host, token)
            if method == WebTarget.Method.DNS
            else verify_https_file(host, token)
        )
        result: Literal["verified", "mismatch", "unavailable", "stale"] = (
            "verified" if matched else "mismatch"
        )
    except (VerificationError, ValueError):
        result = "unavailable"
    with transaction.atomic():
        _lock_web_operator(actor, require_mcp_permission)
        asset = Asset.objects.select_for_update().filter(pk=asset_id).first()
        current_target = WebTarget.objects.select_for_update().filter(asset_id=asset_id).first()
        if current_target is None or asset is None:
            WebVerificationEvent.objects.create(
                asset=asset,
                asset_id_snapshot=asset_id,
                actor_id=actor.pk,
                host=host,
                source_revision=revision,
                method=method,
                outcome=WebVerificationEvent.Outcome.STALE,
            )
            return "stale"
        target = current_target
        if (
            target.pk != target_id
            or target.source_revision != revision
            or target.host != host
            or target.challenge != token
            or target.challenge_method != method
            or target.challenge_expires_at is None
            or target.challenge_expires_at <= timezone.now()
        ):
            result = "stale"
        if result == "verified":
            target.verified_at = timezone.now()
            target.verified_until = target.verified_at + VERIFICATION_LIFETIME
            target.verified_method = method
            target.challenge = ""
            target.challenge_method = ""
            target.challenge_expires_at = None
            target.save(
                update_fields=[
                    "verified_at",
                    "verified_until",
                    "verified_method",
                    "challenge",
                    "challenge_method",
                    "challenge_expires_at",
                ]
            )
        outcomes = {
            "verified": WebVerificationEvent.Outcome.VERIFIED,
            "mismatch": WebVerificationEvent.Outcome.MISMATCH,
            "unavailable": WebVerificationEvent.Outcome.ERROR,
            "stale": WebVerificationEvent.Outcome.STALE,
        }
        _event(
            target,
            actor_id=actor.pk,
            outcome=outcomes[result],
            method=method,
            verified_until=target.verified_until if result == "verified" else None,
            host=host,
            revision=revision,
        )
    return result
