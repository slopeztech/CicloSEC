"""Local SPDX catalog snapshots and license declaration evaluation."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from importlib.metadata import version
from importlib.resources import files
from typing import Any, Protocol

import yaml
from django.db import transaction
from license_expression import ExpressionParseError, get_spdx_licensing

from ciclosec.inventory.models import (
    ComponentLicenseDeclaration,
    ComponentOccurrence,
    LicenseCatalogSnapshot,
)


class LicenseInput(Protocol):
    @property
    def provenance(self) -> str: ...

    @property
    def source_location(self) -> str: ...

    @property
    def raw_value(self) -> str | None: ...

    @property
    def expression(self) -> str | None: ...


def _bundled_catalog() -> tuple[str, str, str, list[dict[str, Any]]]:
    package_data = files("license_expression").joinpath("data")
    about = yaml.safe_load(
        package_data.joinpath("license_key_index.json.ABOUT").read_text(encoding="utf-8")
    )
    index = json.loads(
        package_data.joinpath("scancode-licensedb-index.json").read_text(encoding="utf-8")
    )
    records: dict[str, dict[str, Any]] = {}
    for record in index:
        identifier = record.get("spdx_license_key")
        if not isinstance(identifier, str) or identifier.startswith("LicenseRef-"):
            continue
        aliases = sorted(
            alias
            for alias in (record.get("other_spdx_license_keys") or [])
            if isinstance(alias, str) and not alias.startswith("LicenseRef-")
        )
        records[identifier] = {
            "id": identifier,
            "is_exception": bool(record.get("is_exception")),
            "is_deprecated": bool(record.get("is_deprecated")),
            "aliases": aliases,
        }
    identifiers = [records[key] for key in sorted(records)]
    spdx_version = str(about["spdx_license_list_version"])
    source_url = str(about["download_url"])
    attribution = (
        f"SPDX License List {spdx_version}; ScanCode LicenseDB, CC-BY-4.0; "
        f"source: {about['homepage_url']}"
    )
    return spdx_version, source_url, attribution, identifiers


@transaction.atomic
def synchronize_license_catalog(*, actor_id: int | None = None) -> LicenseCatalogSnapshot:
    """Snapshot the installed SPDX identifier list without fetching license texts."""
    spdx_version, source_url, attribution, identifiers = _bundled_catalog()
    canonical = json.dumps(
        {"spdx_version": spdx_version, "identifiers": identifiers},
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    checksum = hashlib.sha256(canonical).hexdigest()

    active = LicenseCatalogSnapshot.objects.select_for_update().filter(is_active=True).first()
    if active is not None and active.checksum_sha256 == checksum:
        return active
    LicenseCatalogSnapshot.objects.filter(is_active=True).update(is_active=False)
    snapshot, _ = LicenseCatalogSnapshot.objects.get_or_create(
        checksum_sha256=checksum,
        defaults={
            "spdx_version": spdx_version,
            "provider_version": version("license-expression"),
            "source_url": source_url,
            "attribution": attribution,
            "identifiers": identifiers,
            "is_active": True,
            "created_by_id": actor_id,
        },
    )
    if not snapshot.is_active:
        snapshot.is_active = True
        snapshot.save(update_fields=["is_active"])
    return snapshot


def active_license_catalog() -> LicenseCatalogSnapshot:
    snapshot = LicenseCatalogSnapshot.objects.filter(is_active=True).first()
    if snapshot is None:
        return synchronize_license_catalog()
    return snapshot


def _expression_identifiers(expression: Any) -> list[str]:
    identifiers: set[str] = set()
    for symbol in expression.symbols:
        license_symbol = getattr(symbol, "license_symbol", None)
        exception_symbol = getattr(symbol, "exception_symbol", None)
        if license_symbol is not None and exception_symbol is not None:
            identifiers.add(license_symbol.key)
            identifiers.add(exception_symbol.key)
        else:
            key = getattr(symbol, "key", None)
            if isinstance(key, str):
                identifiers.add(key)
    return sorted(identifiers)


def assess_license_expression(
    expression: str | None,
    snapshot: LicenseCatalogSnapshot,
) -> dict[str, Any]:
    """Parse SPDX syntax and identify unresolved/custom IDs without legal conclusions."""
    if expression is None or not expression.strip():
        return {
            "normalized_expression": "",
            "status": ComponentLicenseDeclaration.Status.UNKNOWN,
            "license_identifiers": [],
            "unresolved_identifiers": [],
        }

    normalized_literal = expression.strip()
    if normalized_literal.upper() == "NOASSERTION":
        return {
            "normalized_expression": "NOASSERTION",
            "status": ComponentLicenseDeclaration.Status.NO_ASSERTION,
            "license_identifiers": [],
            "unresolved_identifiers": [],
        }
    if normalized_literal.upper() == "NONE":
        return {
            "normalized_expression": "NONE",
            "status": ComponentLicenseDeclaration.Status.NONE,
            "license_identifiers": [],
            "unresolved_identifiers": [],
        }

    try:
        parsed = get_spdx_licensing().parse(normalized_literal, validate=False)
    except ExpressionParseError:
        return {
            "normalized_expression": "",
            "status": ComponentLicenseDeclaration.Status.INVALID,
            "license_identifiers": [],
            "unresolved_identifiers": [],
        }

    identifiers = _expression_identifiers(parsed)
    known_ids = {
        accepted_id
        for item in snapshot.identifiers
        for accepted_id in [item["id"], *item["aliases"]]
    }
    custom_ids = [
        identifier for identifier in identifiers if re.search(r"(?:^|:)LicenseRef-", identifier)
    ]
    unresolved = [
        identifier
        for identifier in identifiers
        if identifier not in known_ids and identifier not in custom_ids
    ]
    status = (
        ComponentLicenseDeclaration.Status.UNKNOWN
        if unresolved
        else ComponentLicenseDeclaration.Status.CUSTOM
        if custom_ids
        else ComponentLicenseDeclaration.Status.VALID
    )
    return {
        "normalized_expression": parsed.render(),
        "status": status,
        "license_identifiers": identifiers,
        "unresolved_identifiers": unresolved,
    }


def persist_license_declarations(
    *,
    occurrence: ComponentOccurrence,
    declarations: Sequence[LicenseInput],
    snapshot: LicenseCatalogSnapshot,
) -> None:
    ComponentLicenseDeclaration.objects.bulk_create(
        [
            ComponentLicenseDeclaration(
                occurrence=occurrence,
                catalog_snapshot=snapshot,
                position=position,
                provenance=declaration.provenance,
                source_location=declaration.source_location,
                raw_value=declaration.raw_value,
                expression=declaration.expression or "",
                **assess_license_expression(declaration.expression, snapshot),
            )
            for position, declaration in enumerate(declarations)
        ]
    )
