"""Persistence and interchange tests for SBOM inventory records."""

import hashlib
import json
from pathlib import Path

import pytest

from ciclosec.assets.models import Asset
from ciclosec.inventory.models import (
    Component,
    ComponentDependency,
    ComponentOccurrence,
    SBOMDocument,
)
from ciclosec.inventory.sbom import (
    SBOMValidationError,
    export_original_sbom,
    export_sbom,
    ingest_sbom,
    parse_sbom,
)
from ciclosec.scans.models import ScanRun

FIXTURES = Path(__file__).parents[1] / "fixtures" / "sbom"


@pytest.fixture
def successful_scan() -> ScanRun:
    asset = Asset.objects.create(name="sample-app", kind=Asset.Kind.REPOSITORY)
    return ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        scanner_version="1.0",
        status=ScanRun.Status.SUCCEEDED,
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("sbom_format", "fixture"),
    [
        (SBOMDocument.Format.CYCLONEDX, "cyclonedx-1.7.json"),
        (SBOMDocument.Format.SPDX, "spdx-2.3.json"),
    ],
)
def test_ingestion_persists_components_edges_and_stable_checksum(
    successful_scan: ScanRun,
    sbom_format: str,
    fixture: str,
) -> None:
    payload = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))

    document = ingest_sbom(successful_scan, sbom_format, payload)

    assert document.component_count == 2
    assert ComponentOccurrence.objects.filter(sbom_document=document).count() == 2
    assert ComponentDependency.objects.filter(sbom_document=document).count() == 1
    assert document.occurrences.get(relationship="direct").component.name == "Flask"
    assert document.occurrences.get(relationship="transitive").component.name == "Werkzeug"
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    assert document.checksum_sha256 == hashlib.sha256(canonical).hexdigest()


@pytest.mark.django_db
def test_reingestion_is_idempotent_for_one_scan_and_format(successful_scan: ScanRun) -> None:
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))

    first = ingest_sbom(successful_scan, SBOMDocument.Format.CYCLONEDX, payload)
    second = ingest_sbom(successful_scan, SBOMDocument.Format.CYCLONEDX, payload)

    assert first.pk == second.pk
    assert SBOMDocument.objects.filter(scan_run=successful_scan).count() == 1
    assert ComponentOccurrence.objects.filter(sbom_document=second).count() == 2
    assert Component.objects.count() == 2


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("sbom_format", "fixture"),
    [
        (SBOMDocument.Format.CYCLONEDX, "cyclonedx-1.7.json"),
        (SBOMDocument.Format.SPDX, "spdx-2.3.json"),
    ],
)
def test_original_bytes_are_preserved_with_an_independent_checksum(
    successful_scan: ScanRun, sbom_format: str, fixture: str,
) -> None:
    original = (FIXTURES / fixture).read_bytes() + b"\r\n "
    document = ingest_sbom(successful_scan, sbom_format, original, preserve_original=True)
    document.refresh_from_db()

    assert export_original_sbom(document) == original
    assert document.original_checksum_sha256 == hashlib.sha256(original).hexdigest()
    assert document.checksum_sha256 != document.original_checksum_sha256


@pytest.mark.django_db
def test_original_is_not_invented_and_is_cleared_on_replacement(successful_scan: ScanRun) -> None:
    original = (FIXTURES / "cyclonedx-1.7.json").read_bytes()
    document = ingest_sbom(
        successful_scan, SBOMDocument.Format.CYCLONEDX, original, preserve_original=True
    )
    replacement = ingest_sbom(
        successful_scan, SBOMDocument.Format.CYCLONEDX, json.loads(original)
    )
    assert replacement.pk == document.pk
    assert replacement.original_payload is None
    assert replacement.original_checksum_sha256 == ""
    with pytest.raises(SBOMValidationError, match="original.*unavailable"):
        export_original_sbom(replacement)
    with pytest.raises(SBOMValidationError, match="original.*bytes or text"):
        ingest_sbom(
            successful_scan, SBOMDocument.Format.CYCLONEDX, json.loads(original),
            preserve_original=True,
        )


@pytest.mark.django_db
def test_original_export_rejects_checksum_mismatch(successful_scan: ScanRun) -> None:
    original = (FIXTURES / "cyclonedx-1.7.json").read_bytes()
    document = ingest_sbom(
        successful_scan, SBOMDocument.Format.CYCLONEDX, original, preserve_original=True
    )
    document.original_payload = b"corrupted"
    document.save(update_fields=["original_payload"])
    document.refresh_from_db()
    with pytest.raises(SBOMValidationError, match="checksum"):
        export_original_sbom(document)


@pytest.mark.django_db
def test_original_preservation_is_opt_in_and_invalid_replacement_does_not_destroy_it(
    successful_scan: ScanRun,
) -> None:
    text = (FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8")
    document = ingest_sbom(successful_scan, SBOMDocument.Format.CYCLONEDX, text)
    assert document.original_payload is None
    document = ingest_sbom(
        successful_scan, SBOMDocument.Format.CYCLONEDX, text, preserve_original=True
    )
    with pytest.raises(SBOMValidationError):
        ingest_sbom(
            successful_scan, SBOMDocument.Format.CYCLONEDX, b"not-json",
            preserve_original=True,
        )
    document.refresh_from_db()
    assert export_original_sbom(document) == text.encode("utf-8")


@pytest.mark.django_db
def test_invalid_sbom_is_not_persisted(successful_scan: ScanRun) -> None:
    with pytest.raises(SBOMValidationError):
        ingest_sbom(
            successful_scan,
            SBOMDocument.Format.CYCLONEDX,
            {"bomFormat": "CycloneDX", "specVersion": "9.9"},
        )

    assert SBOMDocument.objects.count() == 0


@pytest.mark.django_db
def test_queued_scan_cannot_be_given_a_success_shaped_sbom() -> None:
    asset = Asset.objects.create(name="queued-app", kind=Asset.Kind.REPOSITORY)
    queued_scan = ScanRun.objects.create(asset=asset, scanner_name="fixture-scanner")
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))

    with pytest.raises(SBOMValidationError, match="succeeded or partial"):
        ingest_sbom(queued_scan, SBOMDocument.Format.CYCLONEDX, payload)

    assert SBOMDocument.objects.count() == 0


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("sbom_format", "fixture"),
    [
        (SBOMDocument.Format.CYCLONEDX, "cyclonedx-1.7.json"),
        (SBOMDocument.Format.SPDX, "spdx-2.3.json"),
    ],
)
def test_same_format_export_preserves_original_validated_document(
    successful_scan: ScanRun,
    sbom_format: str,
    fixture: str,
) -> None:
    payload = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))
    if sbom_format == SBOMDocument.Format.CYCLONEDX:
        payload["components"][0]["scope"] = "optional"
    else:
        payload["packages"][0]["comment"] = "Preserve the source document."
    document = ingest_sbom(successful_scan, sbom_format, payload)

    exported = export_sbom(document, sbom_format)
    normalized = parse_sbom(sbom_format, exported)

    assert json.loads(exported) == payload
    assert normalized.payload == payload
    assert len(normalized.components) == document.component_count


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("source_format", "fixture", "target_format"),
    [
        (
            SBOMDocument.Format.CYCLONEDX,
            "cyclonedx-1.7.json",
            SBOMDocument.Format.SPDX,
        ),
        (
            SBOMDocument.Format.SPDX,
            "spdx-2.3.json",
            SBOMDocument.Format.CYCLONEDX,
        ),
    ],
)
def test_cross_format_export_is_rejected_when_conversion_may_lose_information(
    successful_scan: ScanRun,
    source_format: str,
    fixture: str,
    target_format: str,
) -> None:
    payload = json.loads((FIXTURES / fixture).read_text(encoding="utf-8"))
    document = ingest_sbom(successful_scan, source_format, payload)

    with pytest.raises(SBOMValidationError, match="conversion can lose information"):
        export_sbom(document, target_format)
