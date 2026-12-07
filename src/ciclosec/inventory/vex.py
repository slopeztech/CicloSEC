"""Signed CycloneDX VEX/VDR ingestion and selected unsigned exports."""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

import rfc8785
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
    utils,
)
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonValidator
from django.contrib.admin.models import ADDITION, CHANGE
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from packageurl import PackageURL

from ciclosec.assets.models import CIIdentity, Project, ProjectVersion
from ciclosec.assets.portfolio import _audit, _lock_administrator
from ciclosec.common.settings_service import get_effective_config
from ciclosec.inventory.models import (
    VEXDocument,
    VEXExportAuditEntry,
    VEXReviewEvent,
    VEXStatement,
    VEXTrustedIssuer,
)
from ciclosec.inventory.sbom import CYCLONEDX_SCHEMA_VERSIONS
from ciclosec.notifications.models import NotificationRoute
from ciclosec.notifications.services import record_event

MAX_SUPPORTED_SIGNATURE_BYTES = 16 * 1024
_SUPPORTED_ALGORITHMS = {
    "ES256": (ec.ECDSA, ec.SECP256R1, hashes.SHA256),
    "ES384": (ec.ECDSA, ec.SECP384R1, hashes.SHA384),
    "ES512": (ec.ECDSA, ec.SECP521R1, hashes.SHA512),
    "RS256": (rsa.RSAPublicKey, padding.PKCS1v15, hashes.SHA256),
    "RS384": (rsa.RSAPublicKey, padding.PKCS1v15, hashes.SHA384),
    "RS512": (rsa.RSAPublicKey, padding.PKCS1v15, hashes.SHA512),
    "PS256": (rsa.RSAPublicKey, padding.PSS, hashes.SHA256),
    "PS384": (rsa.RSAPublicKey, padding.PSS, hashes.SHA384),
    "PS512": (rsa.RSAPublicKey, padding.PSS, hashes.SHA512),
    "Ed25519": (ed25519.Ed25519PublicKey,),
    "Ed448": (ed448.Ed448PublicKey,),
}
_VEX_STATES = {
    "exploitable",
    "in_triage",
    "not_affected",
    "resolved",
    "resolved_with_pedigree",
    "false_positive",
}
_JSF_CORE_PROPERTIES = {"algorithm", "keyId", "publicKey", "value"}
Channel = Literal["API", "MCP", "UI"]


class VEXValidationError(ValueError):
    """Raised when a VEX/VDR document fails format, trust, or scope validation."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VEXValidationError("Document contains a duplicate JSON key.")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise VEXValidationError("Document contains a non-finite JSON number.")


def _decode_b64url(value: object) -> bytes:
    if not isinstance(value, str) or not value or len(value) > MAX_SUPPORTED_SIGNATURE_BYTES * 2:
        raise VEXValidationError("Signature key or value is malformed.")
    try:
        return base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error):
        raise VEXValidationError("Signature key or value is malformed.") from None


def _load_public_key(pem: str) -> PublicKeyTypes:
    try:
        key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError, UnsupportedAlgorithm):
        raise ValidationError({"public_key_pem": "A valid public-key PEM is required."}) from None
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            raise ValidationError({"public_key_pem": "RSA keys must be at least 2048 bits."})
    elif not isinstance(
        key,
        (
            ec.EllipticCurvePublicKey,
            ed25519.Ed25519PublicKey,
            ed448.Ed448PublicKey,
        ),
    ):
        raise ValidationError({"public_key_pem": "This public-key type is not supported."})
    return key


def _public_key_der(key: PublicKeyTypes) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _key_algorithms(key: PublicKeyTypes) -> set[str]:
    if isinstance(key, rsa.RSAPublicKey):
        return {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {
            256: {"ES256"},
            384: {"ES384"},
            521: {"ES512"},
        }.get(key.curve.key_size, set())
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"Ed25519"}
    if isinstance(key, ed448.Ed448PublicKey):
        return {"Ed448"}
    return set()


def _jwk_public_key(jwk: object) -> PublicKeyTypes:
    if not isinstance(jwk, dict):
        raise VEXValidationError("The signature public key is malformed.")
    try:
        key_type = jwk["kty"]
        if key_type == "EC":
            if set(jwk) != {"kty", "crv", "x", "y"}:
                raise VEXValidationError("The signature public key is malformed.")
            curves: dict[str, ec.EllipticCurve] = {
                "P-256": ec.SECP256R1(),
                "P-384": ec.SECP384R1(),
                "P-521": ec.SECP521R1(),
            }
            curve = curves[jwk["crv"]]
            x = int.from_bytes(_decode_b64url(jwk["x"]), "big")
            y = int.from_bytes(_decode_b64url(jwk["y"]), "big")
            return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
        if key_type == "RSA":
            if set(jwk) != {"kty", "n", "e"}:
                raise VEXValidationError("The signature public key is malformed.")
            n = int.from_bytes(_decode_b64url(jwk["n"]), "big")
            e = int.from_bytes(_decode_b64url(jwk["e"]), "big")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if key_type == "OKP" and jwk["crv"] == "Ed25519":
            if set(jwk) != {"kty", "crv", "x"}:
                raise VEXValidationError("The signature public key is malformed.")
            return ed25519.Ed25519PublicKey.from_public_bytes(_decode_b64url(jwk["x"]))
        if key_type == "OKP" and jwk["crv"] == "Ed448":
            if set(jwk) != {"kty", "crv", "x"}:
                raise VEXValidationError("The signature public key is malformed.")
            return ed448.Ed448PublicKey.from_public_bytes(_decode_b64url(jwk["x"]))
    except (KeyError, TypeError, ValueError, OverflowError):
        raise VEXValidationError("The signature public key is malformed.") from None
    raise VEXValidationError("The signature public key type is not supported.")


def _signature_core(document: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    candidates = [
        (name, value)
        for name, value in document.items()
        if isinstance(value, dict) and "algorithm" in value and "value" in value
    ]
    if len(candidates) != 1:
        raise VEXValidationError("Exactly one simple JSF signature is required.")
    name, signature = candidates[0]
    if set(signature) - _JSF_CORE_PROPERTIES:
        raise VEXValidationError("Unsupported JSF signature options were supplied.")
    if not isinstance(signature.get("keyId"), str) or not signature["keyId"]:
        raise VEXValidationError("A trusted JSF keyId is required.")
    if not isinstance(signature.get("algorithm"), str):
        raise VEXValidationError("The JSF algorithm is missing.")
    return name, signature


def _verify_jsf(document: dict[str, Any], issuer: VEXTrustedIssuer) -> str:
    signature_name, signature = _signature_core(document)
    algorithm = signature.get("algorithm")
    if not isinstance(algorithm, str):
        raise VEXValidationError("The JSF algorithm is missing.")
    if (
        algorithm not in _SUPPORTED_ALGORITHMS
        or algorithm not in issuer.allowed_algorithms
        or signature["keyId"] != issuer.key_id
    ):
        raise VEXValidationError("The JSF key or algorithm is not allowlisted for this project.")

    public_key = _load_public_key(issuer.public_key_pem)
    if "publicKey" in signature:
        supplied_key = _jwk_public_key(signature["publicKey"])
        if _public_key_der(supplied_key) != _public_key_der(public_key):
            raise VEXValidationError("The JSF public key does not match the trusted key.")

    payload_to_verify = copy.deepcopy(document)
    del payload_to_verify[signature_name]["value"]
    try:
        signed_bytes = rfc8785.dumps(payload_to_verify)
    except (
        rfc8785.CanonicalizationError,
        rfc8785.FloatDomainError,
        rfc8785.IntegerDomainError,
        RecursionError,
    ):
        raise VEXValidationError("Document is not valid RFC 8785 JSON.") from None
    signature_bytes = _decode_b64url(signature.get("value"))
    if len(signature_bytes) > MAX_SUPPORTED_SIGNATURE_BYTES:
        raise VEXValidationError("The JSF signature exceeds the supported size.")

    try:
        if algorithm.startswith("ES"):
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise VEXValidationError("The JSF algorithm does not match the trusted key.")
            curve_type, hash_type = _SUPPORTED_ALGORITHMS[algorithm][1:]
            if not isinstance(public_key.curve, curve_type):
                raise VEXValidationError("The JSF algorithm does not match the trusted key.")
            coordinate_size = (public_key.curve.key_size + 7) // 8
            if len(signature_bytes) != coordinate_size * 2:
                raise VEXValidationError("The JSF ECDSA signature has an invalid size.")
            r = int.from_bytes(signature_bytes[:coordinate_size], "big")
            s = int.from_bytes(signature_bytes[coordinate_size:], "big")
            public_key.verify(
                utils.encode_dss_signature(r, s),
                signed_bytes,
                ec.ECDSA(hash_type()),
            )
        elif algorithm.startswith(("RS", "PS")):
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise VEXValidationError("The JSF algorithm does not match the trusted key.")
            hash_type = _SUPPORTED_ALGORITHMS[algorithm][2]
            selected_padding = (
                padding.PSS(
                    mgf=padding.MGF1(hash_type()),
                    salt_length=hash_type().digest_size,
                )
                if algorithm.startswith("PS")
                else padding.PKCS1v15()
            )
            public_key.verify(signature_bytes, signed_bytes, selected_padding, hash_type())
        else:
            if not isinstance(
                public_key,
                (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
            ):
                raise VEXValidationError("The JSF algorithm does not match the trusted key.")
            expected_key_type = _SUPPORTED_ALGORITHMS[algorithm][0]
            if not isinstance(public_key, expected_key_type):
                raise VEXValidationError("The JSF algorithm does not match the trusted key.")
            public_key.verify(signature_bytes, signed_bytes)
    except InvalidSignature:
        raise VEXValidationError("The JSF signature could not be verified.") from None
    return algorithm


def _read_document(
    payload: bytes | str, project_id: int
) -> tuple[dict[str, Any], VEXTrustedIssuer, str]:
    config = get_effective_config().vex
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raw = payload
    if not raw or len(raw) > config.max_document_bytes:
        raise VEXValidationError("VEX/VDR document is empty or exceeds the size limit.")
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise VEXValidationError("VEX/VDR document is not valid UTF-8 JSON.") from None
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise VEXValidationError("A CycloneDX JSON VEX/VDR document is required.")

    version = document.get("specVersion")
    if (
        not isinstance(version, str)
        or version not in config.allowed_spec_versions
        or version not in CYCLONEDX_SCHEMA_VERSIONS
        or version not in {"1.4", "1.5", "1.6", "1.7"}
    ):
        raise VEXValidationError("CycloneDX version is not enabled or supported.")
    signature_name, signature = _signature_core(document)
    try:
        schema_document = copy.deepcopy(document)
        del schema_document[signature_name]
        schema_payload = rfc8785.dumps(schema_document)
    except (
        rfc8785.CanonicalizationError,
        rfc8785.FloatDomainError,
        rfc8785.IntegerDomainError,
        RecursionError,
    ):
        raise VEXValidationError("Document is not valid RFC 8785 JSON.") from None
    schema_version: SchemaVersion = CYCLONEDX_SCHEMA_VERSIONS[version]
    if JsonValidator(schema_version).validate_str(schema_payload.decode("utf-8")) is not None:
        raise VEXValidationError("CycloneDX document does not conform to its JSON schema.")

    key_id = signature["keyId"]
    issuer = VEXTrustedIssuer.objects.filter(
        project_id=project_id,
        key_id=key_id,
        revoked_at__isnull=True,
    ).first()
    if issuer is None:
        raise VEXValidationError("The document signer is not allowlisted for this project.")
    algorithm = _verify_jsf(document, issuer)
    return document, issuer, algorithm


def _validated_statements(
    document: dict[str, Any], profile: str
) -> list[tuple[str, list[str], str, str, dict[str, Any]]]:
    if profile not in VEXDocument.Profile.values:
        raise VEXValidationError("Profile must be VEX or VDR.")
    vulnerabilities = document.get("vulnerabilities")
    maximum = get_effective_config().vex.max_statements
    if (
        not isinstance(vulnerabilities, list)
        or not vulnerabilities
        or len(vulnerabilities) > maximum
    ):
        raise VEXValidationError("Document has no vulnerabilities or exceeds the statement limit.")

    component_refs: dict[str, str] = {}
    components = document.get("components", [])
    if not isinstance(components, list):
        raise VEXValidationError("CycloneDX components must be an array.")
    for component in components:
        if not isinstance(component, dict):
            raise VEXValidationError("CycloneDX component entry is malformed.")
        ref = component.get("bom-ref")
        purl = component.get("purl")
        if ref is not None:
            if not isinstance(ref, str) or not ref or ref in component_refs:
                raise VEXValidationError("CycloneDX component references must be unique.")
            if purl is not None:
                if not isinstance(purl, str):
                    raise VEXValidationError("Component PURL is malformed.")
                try:
                    purl = PackageURL.from_string(purl).to_string()
                except ValueError:
                    raise VEXValidationError("Component PURL is malformed.") from None
                component_refs[ref] = purl

    result: list[tuple[str, list[str], str, str, dict[str, Any]]] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            raise VEXValidationError("CycloneDX vulnerability entry is malformed.")
        vulnerability_id = vulnerability.get("id")
        if not isinstance(vulnerability_id, str) or not vulnerability_id.strip():
            raise VEXValidationError("Each vulnerability must have a non-empty ID.")
        if len(vulnerability_id) > 255:
            raise VEXValidationError("Vulnerability ID exceeds the supported length.")
        analysis = vulnerability.get("analysis", {})
        if not isinstance(analysis, dict):
            raise VEXValidationError("Vulnerability analysis is malformed.")
        state = analysis.get("state", "")
        justification = analysis.get("justification", "")
        if not isinstance(state, str) or not isinstance(justification, str):
            raise VEXValidationError("Vulnerability analysis values must be strings.")
        if profile == VEXDocument.Profile.VEX and state not in _VEX_STATES:
            raise VEXValidationError("Every VEX statement requires a supported analysis state.")
        if state and state not in _VEX_STATES:
            raise VEXValidationError("Vulnerability analysis state is unsupported.")

        affected_purls: list[str] = []
        affects = vulnerability.get("affects", [])
        if not isinstance(affects, list):
            raise VEXValidationError("Vulnerability affects must be an array.")
        for affected in affects:
            if not isinstance(affected, dict) or not isinstance(affected.get("ref"), str):
                raise VEXValidationError("Affected component reference is malformed.")
            ref = affected["ref"]
            purl = component_refs.get(ref)
            if purl is None:
                try:
                    purl = PackageURL.from_string(ref).to_string()
                except ValueError:
                    raise VEXValidationError(
                        "Affected component reference does not resolve to a valid PURL."
                    ) from None
            affected_purls.append(purl)
        normalized_purls = sorted(set(affected_purls))
        identity = (vulnerability_id, tuple(normalized_purls))
        if identity in seen:
            raise VEXValidationError("Document contains duplicate vulnerability statements.")
        seen.add(identity)
        result.append((vulnerability_id, normalized_purls, state, justification, vulnerability))
    return result


def _statement_conflicts(
    project_id: int, vulnerability_id: str, affected_purls: Sequence[str], state: str
) -> bool:
    existing = VEXStatement.objects.filter(
        document__project_id=project_id,
        vulnerability_id=vulnerability_id,
    ).exclude(state="")
    for statement in existing:
        if statement.state != state and (
            not affected_purls
            or not statement.affected_purls
            or set(affected_purls).intersection(statement.affected_purls)
        ):
            return True
    return False


@transaction.atomic
def create_vex_trusted_issuer(
    *,
    actor_id: int,
    project_id: int,
    name: str,
    key_id: str,
    public_key_pem: str,
    allowed_algorithms: Sequence[str],
    channel: Channel = "API",
) -> VEXTrustedIssuer:
    _lock_administrator(actor_id)
    if not get_user_model().objects.filter(
        pk=actor_id, is_active=True, is_staff=True, is_superuser=True
    ).exists():
        raise PermissionDenied("VEX trust administration requires a superuser.")
    project = Project.objects.select_for_update().get(pk=project_id)
    if project.archived:
        raise ValidationError({"project_id": "Archived projects cannot add trusted issuers."})
    key_id = key_id.strip()
    name = name.strip()
    algorithms = sorted(set(allowed_algorithms))
    if not name or len(name) > 128 or not key_id or len(key_id) > 256:
        raise ValidationError({"issuer": "Issuer name and key ID are required."})
    if not algorithms or set(algorithms) - _SUPPORTED_ALGORITHMS.keys():
        raise ValidationError({"allowed_algorithms": "Select supported asymmetric JSF algorithms."})
    key = _load_public_key(public_key_pem)
    if set(algorithms) - _key_algorithms(key):
        raise ValidationError({"allowed_algorithms": "Algorithms must match the public-key type."})
    normalized_pem = key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    try:
        issuer = VEXTrustedIssuer.objects.create(
            project=project,
            created_by_id=actor_id,
            name=name,
            key_id=key_id,
            public_key_pem=normalized_pem,
            allowed_algorithms=algorithms,
        )
    except IntegrityError:
        raise ValidationError(
            {"key_id": "This key ID is already registered for the project."}
        ) from None
    _audit(actor_id, issuer, ADDITION, channel)
    return issuer


@transaction.atomic
def revoke_vex_trusted_issuer(
    *, actor_id: int, issuer_id: int, channel: Channel = "API"
) -> None:
    _lock_administrator(actor_id)
    if not get_user_model().objects.filter(
        pk=actor_id, is_active=True, is_staff=True, is_superuser=True
    ).exists():
        raise PermissionDenied("VEX trust administration requires a superuser.")
    issuer = VEXTrustedIssuer.objects.select_for_update().get(pk=issuer_id)
    if issuer.revoked_at is None:
        issuer.revoked_at = timezone.now()
        issuer.save(update_fields=["revoked_at"])
        _audit(actor_id, issuer, CHANGE, channel)


@transaction.atomic
def import_vex_document(
    *,
    project_version_id: int,
    profile: str,
    payload: bytes | str,
    channel: str,
    actor_id: int | None = None,
    ci_identity: CIIdentity | None = None,
) -> tuple[VEXDocument, bool]:
    version = ProjectVersion.objects.select_for_update().select_related("project").get(
        pk=project_version_id
    )
    if version.project.archived or version.archived:
        raise ValidationError({"project_version_id": "Archived projects cannot import VEX/VDR."})
    if (actor_id is None) == (ci_identity is None):
        raise ValidationError("Exactly one human or CI import actor is required.")
    if ci_identity is not None and ci_identity.project_id != version.project_id:
        raise PermissionDenied("CI identity and VEX project do not match.")

    document, issuer, algorithm = _read_document(payload, version.project_id)
    statements = _validated_statements(document, profile)
    checksum_payload = payload.encode("utf-8") if isinstance(payload, str) else payload
    checksum = hashlib.sha256(checksum_payload).hexdigest()
    existing = VEXDocument.objects.filter(
        project_version_id=version.pk,
        checksum_sha256=checksum,
    ).first()
    if existing is not None:
        return existing, False

    vex_document = VEXDocument.objects.create(
        project=version.project,
        project_version=version,
        issuer=issuer,
        imported_by_id=actor_id,
        ci_identity=ci_identity,
        profile=profile,
        spec_version=document["specVersion"],
        signature_algorithm=algorithm,
        checksum_sha256=checksum,
        payload=document,
        channel=channel,
    )
    VEXStatement.objects.bulk_create(
        [
            VEXStatement(
                document=vex_document,
                position=position,
                vulnerability_id=vulnerability_id,
                affected_purls=affected_purls,
                state=state,
                justification=justification,
                raw_vulnerability=raw_vulnerability,
                conflict=_statement_conflicts(
                    version.project_id,
                    vulnerability_id,
                    affected_purls,
                    state,
                ),
            )
            for position, (
                vulnerability_id,
                affected_purls,
                state,
                justification,
                raw_vulnerability,
            ) in enumerate(statements)
        ]
    )
    record_event(
        event_type=NotificationRoute.EventType.IMPORT_SUCCEEDED,
        dedupe_key=f"vex-import:{vex_document.pk}",
        project_id=version.project_id,
        payload={
            "import_id": vex_document.pk,
            "project_version_id": version.pk,
            "format": profile,
        },
    )
    return vex_document, True


@transaction.atomic
def review_vex_statement(
    *,
    actor_id: int,
    statement_id: int,
    status: str,
    rationale: str,
) -> VEXStatement:
    if status not in {
        VEXStatement.ReviewStatus.ACCEPTED,
        VEXStatement.ReviewStatus.REJECTED,
    }:
        raise ValidationError({"status": "Review status must be accepted or rejected."})
    rationale = rationale.strip()
    if not rationale or len(rationale) > 4000:
        raise ValidationError({"rationale": "A rationale of 1 to 4000 characters is required."})
    from ciclosec.assets.access import require_project_permission

    statement = VEXStatement.objects.select_for_update().select_related(
        "document__project"
    ).get(pk=statement_id)
    require_project_permission(actor_id, statement.document.project_id, "operate")
    if statement.review_status != status:
        statement.review_status = status
        statement.save(update_fields=["review_status"])
    VEXReviewEvent.objects.create(
        statement=statement,
        actor_id=actor_id,
        status=status,
        rationale=rationale,
    )
    return statement


@transaction.atomic
def export_vex_document(
    *,
    actor_id: int,
    project_id: int,
    project_version_id: int,
    statement_ids: Sequence[int],
    profile: str,
    spec_version: str,
    channel: str,
) -> tuple[bytes, str]:
    from ciclosec.assets.access import require_project_permission

    require_project_permission(actor_id, project_id, "export_vex")
    config = get_effective_config().vex
    if spec_version not in config.allowed_spec_versions:
        raise ValidationError({"spec_version": "CycloneDX version is not enabled."})
    if profile not in VEXDocument.Profile.values:
        raise ValidationError({"profile": "Profile must be VEX or VDR."})
    selected_ids = list(dict.fromkeys(statement_ids))
    if not selected_ids or len(selected_ids) != len(statement_ids):
        raise ValidationError({"statement_ids": "Select unique VEX statements explicitly."})
    if len(selected_ids) > config.max_statements:
        raise ValidationError({"statement_ids": "Too many VEX statements were selected."})
    version = ProjectVersion.objects.select_related("project").get(
        pk=project_version_id,
        project_id=project_id,
    )
    if version.archived or version.project.archived:
        raise ValidationError({"project_version_id": "Archived versions cannot be exported."})
    statements = list(
        VEXStatement.objects.select_related("document").filter(
            pk__in=selected_ids,
            document__project_id=project_id,
            document__project_version_id=project_version_id,
            review_status=VEXStatement.ReviewStatus.ACCEPTED,
            conflict=False,
        ).order_by("pk")
    )
    if len(statements) != len(selected_ids):
        raise ValidationError({
            "statement_ids": (
                "Every selected statement must be reviewed, conflict-free, and in scope."
            )
        })
    if profile == VEXDocument.Profile.VEX and any(not item.state for item in statements):
        raise ValidationError({
            "statement_ids": "VEX export requires an analysis state per statement."
        })

    purls = sorted({purl for item in statements for purl in item.affected_purls})
    component_refs: dict[str, dict[str, str]] = {}
    for purl in purls:
        parsed_purl = PackageURL.from_string(purl)
        component_refs[purl] = {
            "type": "library",
            "bom-ref": purl,
            "name": parsed_purl.name,
            "purl": purl,
        }
        if parsed_purl.version:
            component_refs[purl]["version"] = parsed_purl.version

    vulnerabilities: list[dict[str, Any]] = []
    for item in statements:
        vulnerability: dict[str, Any] = {
            "id": item.vulnerability_id,
            "affects": [{"ref": purl} for purl in item.affected_purls],
        }
        analysis: dict[str, str] = {}
        if item.state:
            analysis["state"] = item.state
        if item.justification:
            analysis["justification"] = item.justification
        if analysis:
            vulnerability["analysis"] = analysis
        vulnerabilities.append(vulnerability)

    now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    product_ref = f"urn:ciclosec:project:{project_id}:version:{project_version_id}"
    export_document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "component": {
                "type": "application",
                "bom-ref": product_ref,
                "name": version.project.name,
                "version": version.name,
            },
            "properties": [{"name": "ciclosec:signature", "value": "unsigned"}],
        },
        "components": list(component_refs.values()),
        "vulnerabilities": vulnerabilities,
    }
    try:
        content = rfc8785.dumps(export_document)
    except (
        rfc8785.CanonicalizationError,
        rfc8785.FloatDomainError,
        rfc8785.IntegerDomainError,
        RecursionError,
    ):
        raise ValidationError("Generated VEX/VDR could not be canonicalized.") from None
    checksum = hashlib.sha256(content).hexdigest()
    VEXExportAuditEntry.objects.create(
        actor_id=actor_id,
        project_id=project_id,
        project_version_id=project_version_id,
        profile=profile,
        spec_version=spec_version,
        checksum_sha256=checksum,
        selected_statement_ids=selected_ids,
        channel=channel,
    )
    return content, checksum


def vex_issuer_result(issuer: VEXTrustedIssuer) -> dict[str, Any]:
    return {
        "id": issuer.pk,
        "project_id": issuer.project_id,
        "name": issuer.name,
        "key_id": issuer.key_id,
        "allowed_algorithms": issuer.allowed_algorithms,
        "revoked_at": issuer.revoked_at,
        "created_at": issuer.created_at,
    }


def vex_document_result(document: VEXDocument) -> dict[str, Any]:
    return {
        "id": document.pk,
        "project_id": document.project_id,
        "project_version_id": document.project_version_id,
        "issuer_id": document.issuer_id,
        "profile": document.profile,
        "spec_version": document.spec_version,
        "signature_algorithm": document.signature_algorithm,
        "checksum_sha256": document.checksum_sha256,
        "channel": document.channel,
        "statement_count": document.statements.count(),
        "imported_at": document.imported_at,
    }


def vex_statement_result(statement: VEXStatement) -> dict[str, Any]:
    return {
        "id": statement.pk,
        "document_id": statement.document_id,
        "vulnerability_id": statement.vulnerability_id,
        "affected_purls": statement.affected_purls,
        "state": statement.state,
        "justification": statement.justification,
        "review_status": statement.review_status,
        "conflict": statement.conflict,
        "raw_vulnerability": statement.raw_vulnerability,
    }
