"""SBOM license provenance and immutable catalog-version tests."""

import json
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import Client

from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.inventory import licenses
from ciclosec.inventory.models import (
    ComponentLicenseDeclaration,
    ComponentOccurrence,
    LicenseCatalogSnapshot,
    LicenseExportAuditEntry,
    LicenseGroup,
    LicenseGroupMember,
    SBOMDocument,
)
from ciclosec.inventory.sbom import ingest_sbom
from ciclosec.scans.models import ScanRun
from ciclosec.web.models import WebPreferences

FIXTURES = Path(__file__).parents[1] / "fixtures" / "sbom"


@pytest.mark.django_db
def test_cyclonedx_license_id_expression_custom_and_absence_are_persisted() -> None:
    asset = Asset.objects.create(name="licensed-app", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["licenses"] = [
        {"license": {"id": "MIT"}},
        {"expression": "Apache-2.0 OR LicenseRef-Company"},
    ]

    document = ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)

    flask = ComponentOccurrence.objects.get(sbom_document=document, bom_ref="pkg-flask")
    declarations = list(flask.license_declarations.order_by("position"))
    assert [item.provenance for item in declarations] == [
        ComponentLicenseDeclaration.Provenance.CYCLONEDX_ID,
        ComponentLicenseDeclaration.Provenance.CYCLONEDX_EXPRESSION,
    ]
    assert [item.status for item in declarations] == [
        ComponentLicenseDeclaration.Status.VALID,
        ComponentLicenseDeclaration.Status.CUSTOM,
    ]
    assert declarations[0].raw_value == "MIT"
    assert declarations[0].catalog_snapshot.is_active
    assert declarations[0].catalog_snapshot.spdx_version == licenses._bundled_catalog()[0]

    werkzeug = ComponentOccurrence.objects.get(sbom_document=document, bom_ref="pkg-werkzeug")
    absence = werkzeug.license_declarations.get()
    assert absence.provenance == ComponentLicenseDeclaration.Provenance.NOT_DECLARED
    assert absence.status == ComponentLicenseDeclaration.Status.UNKNOWN
    assert absence.raw_value is None


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_license_provenance_and_status_follow_dashboard_language(client: Client) -> None:
    user = get_user_model().objects.create_superuser(username="license-language")
    preference = WebPreferences.objects.create(user=user, language="en")
    asset = Asset.objects.create(name="licensed-app", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="fixture-scanner", status=ScanRun.Status.SUCCEEDED
    )
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)
    client.force_login(user)

    english = client.get("/sbom/", {"asset": asset.pk}).content.decode()
    assert "Recognized SPDX expression" in english and "CycloneDX license ID" in english

    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/sbom/", {"asset": asset.pk}).content.decode()
    assert "Expresión SPDX reconocida" in spanish
    assert "Identificador de licencia CycloneDX" in spanish


@pytest.mark.django_db
def test_spdx_declared_license_provenance_and_noassertion_are_retained() -> None:
    asset = Asset.objects.create(name="spdx-licensed-app", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    payload = json.loads((FIXTURES / "spdx-2.3.json").read_text(encoding="utf-8"))
    payload["packages"][0]["licenseDeclared"] = "MIT OR Apache-2.0"
    payload["packages"][1]["licenseDeclared"] = "NOASSERTION"

    document = ingest_sbom(scan, SBOMDocument.Format.SPDX, payload)

    declarations = list(
        ComponentOccurrence.objects.filter(sbom_document=document)
        .order_by("bom_ref")
        .values_list("license_declarations__provenance", "license_declarations__status")
    )
    assert declarations == [
        (
            ComponentLicenseDeclaration.Provenance.SPDX_DECLARED,
            ComponentLicenseDeclaration.Status.VALID,
        ),
        (
            ComponentLicenseDeclaration.Provenance.SPDX_DECLARED,
            ComponentLicenseDeclaration.Status.NO_ASSERTION,
        ),
    ]


@pytest.mark.django_db
def test_catalog_update_preserves_snapshot_for_existing_bom_evidence(monkeypatch) -> None:
    actor = get_user_model().objects.create_superuser(username="license-catalog-admin")
    original_catalog = licenses._bundled_catalog()
    old_snapshot = licenses.synchronize_license_catalog(actor_id=actor.pk)
    asset = Asset.objects.create(name="catalog-stable-app", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
    document = ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)
    occurrence = ComponentOccurrence.objects.get(sbom_document=document, bom_ref="pkg-flask")
    declaration = occurrence.license_declarations.get()
    assert declaration.catalog_snapshot_id == old_snapshot.pk

    changed_identifiers = [
        item for item in original_catalog[3] if item["id"] != "MIT"
    ]
    monkeypatch.setattr(
        licenses,
        "_bundled_catalog",
        lambda: (
            "3.28",
            original_catalog[1],
            original_catalog[2],
            changed_identifiers,
        ),
    )
    new_snapshot = licenses.synchronize_license_catalog(actor_id=actor.pk)
    assert new_snapshot.pk != old_snapshot.pk
    assert new_snapshot.is_active
    assert not LicenseCatalogSnapshot.objects.get(pk=old_snapshot.pk).is_active

    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)
    refreshed_occurrence = ComponentOccurrence.objects.get(
        sbom_document=document, bom_ref="pkg-flask"
    )
    refreshed_declaration = refreshed_occurrence.license_declarations.get()
    assert refreshed_declaration.catalog_snapshot_id == old_snapshot.pk
    assert refreshed_declaration.status == ComponentLicenseDeclaration.Status.VALID


@pytest.mark.django_db
def test_license_inventory_is_available_in_web_api_and_authorized_csv_export() -> None:
    actor = get_user_model().objects.create_superuser(username="license-export-admin")
    asset = Asset.objects.create(name="license-export-app", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    payload["components"][0]["licenses"] = [{"license": {"id": "MIT"}}]
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)
    group = LicenseGroup.objects.create(name="Permisivas")
    LicenseGroupMember.objects.create(group=group, license_identifier="MIT")

    client = Client()
    client.force_login(actor)
    inventory = client.get("/api/inventory/licenses/", {"asset_id": asset.pk})
    assert inventory.status_code == 200
    declaration = inventory.json()["items"][0]["declarations"][0]
    assert declaration["normalized_expression"] == "MIT"
    assert declaration["status"] == ComponentLicenseDeclaration.Status.VALID
    assert "CC-BY-4.0" in declaration["catalog"]["attribution"]
    assert declaration["groups"] == ["Permisivas"]
    filtered = client.get(
        "/api/inventory/licenses/",
        {"asset_id": asset.pk, "status": ComponentLicenseDeclaration.Status.VALID},
    )
    assert filtered.status_code == 200 and filtered.json()["total"] == 1
    no_matches = client.get(
        "/api/inventory/licenses/",
        {"asset_id": asset.pk, "status": ComponentLicenseDeclaration.Status.INVALID},
    )
    assert no_matches.status_code == 200 and no_matches.json()["total"] == 0
    catalog = client.get("/api/inventory/licenses/catalog/")
    assert catalog.status_code == 200 and catalog.json()["spdx_version"]
    groups = client.get("/api/inventory/licenses/groups/")
    assert groups.status_code == 200
    assert groups.json()[0]["license_identifiers"] == ["MIT"]

    page = client.get("/sbom/", {"asset": asset.pk, "scan_id": scan.pk})
    assert page.status_code == 200
    assert b"Declaraciones de licencia" in page.content
    assert b"MIT" in page.content
    assert client.get("/admin/inventory/licensegroup/").status_code == 200

    from ciclosec.mcp.server import list_sbom_licenses

    mcp_inventory = list_sbom_licenses(asset_id=asset.pk)
    assert mcp_inventory.items[0].declarations[0].normalized_expression == "MIT"

    exported = client.get(
        "/api/inventory/licenses/export/",
        {"asset_id": asset.pk, "scan_run_id": scan.pk},
    )
    assert exported.status_code == 200
    assert exported["Content-Type"].startswith("text/csv")
    assert b"MIT" in exported.content
    audit = LicenseExportAuditEntry.objects.get()
    assert audit.actor_id == actor.pk
    assert audit.asset_id == asset.pk
    assert audit.sbom_checksum_sha256
    assert audit.catalog_snapshot_checksums
    assert audit.row_count == 2
    assert audit.channel == LicenseExportAuditEntry.Channel.API


@pytest.mark.django_db
def test_license_export_requires_project_export_grant_when_isolation_is_enabled() -> None:
    admin = get_user_model().objects.create_superuser(username="license-permission-admin")
    reader = get_user_model().objects.create_user(username="license-permission-reader")
    group = Group.objects.create(name="license-readers")
    reader.groups.add(group)
    project = save_project(
        actor_id=admin.pk, name="License project", parent_id=None, archived=False
    )
    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=False,
    )
    asset = Asset.objects.create(
        name="license-permission-app", kind=Asset.Kind.REPOSITORY, project=project
    )
    scan = ScanRun.objects.create(
        asset=asset, scanner_name="fixture-scanner", status=ScanRun.Status.SUCCEEDED
    )
    payload = json.loads((FIXTURES / "cyclonedx-1.7.json").read_text(encoding="utf-8"))
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, payload)
    ConfigurationState.objects.update_or_create(
        pk=1, defaults={"overrides": {"access.project_isolation_enabled": True}}
    )

    client = Client()
    client.force_login(reader)
    assert client.get(
        "/api/inventory/licenses/export/", {"asset_id": asset.pk}
    ).status_code == 403
    sbom_page = client.get("/sbom/", {"asset": asset.pk})
    assert b"Descargar CSV de licencias" not in sbom_page.content

    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=True,
    )
    exported = client.get(
        "/api/inventory/licenses/export/", {"asset_id": asset.pk}
    )
    assert exported.status_code == 200
    assert LicenseExportAuditEntry.objects.get().actor_id == reader.pk
