"""Signed CycloneDX VEX/VDR evidence remains distinct from local triage."""

import base64
import json
from datetime import timedelta

import pytest
import rfc8785
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonValidator
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.ci_identities import create_ci_identity
from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import create_project_version, save_project
from ciclosec.findings.models import FindingDecision
from ciclosec.inventory.models import (
    VEXExportAuditEntry,
    VEXReviewEvent,
    VEXStatement,
)
from ciclosec.inventory.vex import (
    VEXValidationError,
    create_vex_trusted_issuer,
    export_vex_document,
    import_vex_document,
    review_vex_statement,
)
from ciclosec.notifications.models import NotificationEvent, NotificationRoute
from ciclosec.web.models import WebPreferences


def _signed_document(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    state: str = "not_affected",
    justification: str = "",
    key_id: str = "vendor:es256",
    spec_version: str = "1.7",
) -> bytes:
    reference = "pkg:pypi/example@1.2.3"
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {
                "type": "application",
                "bom-ref": "app",
                "name": "example-app",
                "version": "1.0",
            },
        },
        "components": [{
            "type": "library",
            "bom-ref": reference,
            "name": "example",
            "version": "1.2.3",
            "purl": reference,
        }],
        "vulnerabilities": [{
            "id": "CVE-2025-0001",
            "source": {"name": "NVD"},
            "affects": [{"ref": reference}],
            "analysis": {"state": state},
        }],
        "signature": {"algorithm": "ES256", "keyId": key_id},
    }
    if justification:
        document["vulnerabilities"][0]["analysis"]["justification"] = justification
    der_signature = private_key.sign(rfc8785.dumps(document), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_signature)
    raw_signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    document["signature"]["value"] = base64.urlsafe_b64encode(raw_signature).decode().rstrip("=")
    return json.dumps(document, separators=(",", ":")).encode()


@pytest.fixture
def vex_context(configuration_state):
    admin = get_user_model().objects.create_superuser(username="vex-admin", password="test")
    project = save_project(actor_id=admin.pk, name="VEX project", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1.0")
    asset = Asset.objects.create(name="VEX asset", kind=Asset.Kind.REPOSITORY, project=project)
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    issuer = create_vex_trusted_issuer(
        actor_id=admin.pk,
        project_id=project.pk,
        name="Vendor",
        key_id="vendor:es256",
        public_key_pem=public_key_pem,
        allowed_algorithms=["ES256"],
    )
    return admin, project, version, asset, private_key, issuer


@pytest.mark.django_db
def test_vex_dashboard_localizes_evidence_without_changing_export(client, vex_context):
    admin, project, version, _asset, private_key, _issuer = vex_context
    document, _ = import_vex_document(
        project_version_id=version.pk,
        profile="vex",
        payload=_signed_document(private_key, justification="code_not_reachable"),
        channel="API",
        actor_id=admin.pk,
    )
    statement = document.statements.get()
    review_vex_statement(
        actor_id=admin.pk, statement_id=statement.pk, status="accepted", rationale="Reviewed"
    )
    VEXStatement.objects.create(
        document=document,
        position=1,
        vulnerability_id="CVE-2025-0002",
        state="",
        justification="supplier_custom",
        raw_vulnerability={},
        review_status=VEXStatement.ReviewStatus.ACCEPTED,
    )
    preference = WebPreferences.objects.create(user=admin, language="en")
    client.force_login(admin)

    english = client.get("/vex/").content.decode()
    assert "Not affected · Code not reachable" in english
    assert "CVE-2025-0001 · Not affected · VEX project" in english
    assert "JSF key ID" in english and "<th>Checksum</th>" in english
    assert "CVE-2025-0002 · no status · VEX project" in english
    assert "supplier_custom" in english
    preference.language = "es"
    preference.save(update_fields=["language"])
    spanish = client.get("/vex/").content.decode()
    assert "No afectada · Código no alcanzable" in spanish
    assert "CVE-2025-0001 · No afectada · VEX project" in spanish
    assert "ID de clave JSF" in spanish and "<th>Suma de verificación</th>" in spanish
    assert "CVE-2025-0002 · sin estado · VEX project" in spanish
    assert "supplier_custom" in spanish

    statement.refresh_from_db()
    assert (statement.state, statement.justification) == ("not_affected", "code_not_reachable")
    exported, _ = export_vex_document(
        actor_id=admin.pk,
        project_id=project.pk,
        project_version_id=version.pk,
        statement_ids=[statement.pk],
        profile="vex",
        spec_version="1.7",
        channel="API",
    )
    analysis = json.loads(exported)["vulnerabilities"][0]["analysis"]
    assert analysis["state"] == "not_affected"
    assert analysis["justification"] == "code_not_reachable"


@pytest.mark.django_db
def test_signed_vex_import_conflicts_and_export_do_not_change_local_triage(vex_context):
    admin, project, version, _asset, private_key, _issuer = vex_context
    signed_payload = _signed_document(private_key)
    first, created = import_vex_document(
        project_version_id=version.pk,
        profile="vex",
        payload=signed_payload,
        channel="API",
        actor_id=admin.pk,
    )
    assert created is True
    assert NotificationEvent.objects.filter(
        event_type=NotificationRoute.EventType.IMPORT_SUCCEEDED,
        project_id=project.pk,
        dedupe_key=f"vex-import:{first.pk}",
    ).exists()
    same, created_again = import_vex_document(
        project_version_id=version.pk,
        profile="vex",
        payload=signed_payload,
        channel="API",
        actor_id=admin.pk,
    )
    assert same.pk == first.pk
    assert created_again is False

    conflicting, created_conflict = import_vex_document(
        project_version_id=version.pk,
        profile="vex",
        payload=_signed_document(private_key, state="exploitable"),
        channel="API",
        actor_id=admin.pk,
    )
    assert created_conflict is True
    first_statement = first.statements.get()
    conflict_statement = conflicting.statements.get()
    assert conflict_statement.conflict is True
    assert first_statement.review_status == VEXStatement.ReviewStatus.PENDING
    assert FindingDecision.objects.count() == 0

    reviewed = review_vex_statement(
        actor_id=admin.pk,
        statement_id=first_statement.pk,
        status=VEXStatement.ReviewStatus.ACCEPTED,
        rationale="Provider signature and scope reviewed.",
    )
    assert reviewed.review_status == VEXStatement.ReviewStatus.ACCEPTED
    assert VEXReviewEvent.objects.filter(statement=first_statement).count() == 1
    assert FindingDecision.objects.count() == 0

    exported, checksum = export_vex_document(
        actor_id=admin.pk,
        project_id=project.pk,
        project_version_id=version.pk,
        statement_ids=[first_statement.pk],
        profile="vex",
        spec_version="1.7",
        channel="API",
    )
    output = json.loads(exported)
    assert output["metadata"]["properties"] == [
        {"name": "ciclosec:signature", "value": "unsigned"}
    ]
    assert output["vulnerabilities"][0]["id"] == "CVE-2025-0001"
    assert output["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
    assert JsonValidator(SchemaVersion.V1_7).validate_str(exported.decode()) is None
    assert len(checksum) == 64
    assert VEXExportAuditEntry.objects.get().selected_statement_ids == [first_statement.pk]


@pytest.mark.django_db
def test_vex_rejects_tampering_untrusted_keys_and_revoked_issuers(vex_context):
    admin, project, version, _asset, private_key, issuer = vex_context
    tampered = json.loads(_signed_document(private_key))
    tampered["vulnerabilities"][0]["analysis"]["state"] = "exploitable"
    with pytest.raises(VEXValidationError, match="signature"):
        import_vex_document(
            project_version_id=version.pk,
            profile="vex",
            payload=json.dumps(tampered).encode(),
            channel="API",
            actor_id=admin.pk,
        )

    other_project = save_project(
        actor_id=admin.pk, name="Other project", parent_id=None, archived=False
    )
    other_version = create_project_version(
        actor_id=admin.pk, project_id=other_project.pk, name="1.0"
    )
    with pytest.raises(VEXValidationError, match="not allowlisted"):
        import_vex_document(
            project_version_id=other_version.pk,
            profile="vex",
            payload=_signed_document(private_key),
            channel="API",
            actor_id=admin.pk,
        )

    from ciclosec.inventory.vex import revoke_vex_trusted_issuer

    revoke_vex_trusted_issuer(actor_id=admin.pk, issuer_id=issuer.pk)
    with pytest.raises(VEXValidationError, match="not allowlisted"):
        import_vex_document(
            project_version_id=version.pk,
            profile="vex",
            payload=_signed_document(private_key),
            channel="API",
            actor_id=admin.pk,
        )


@pytest.mark.django_db
def test_ci_vex_import_requires_dedicated_project_scoped_permission(vex_context):
    admin, project, version, asset, private_key, _issuer = vex_context
    _, token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="vex-pipeline",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=False,
        can_import_vex=True,
        can_export_sbom=False,
    )
    _, sbom_only_token = create_ci_identity(
        actor_id=admin.pk,
        project_id=project.pk,
        name="sbom-only",
        expires_at=timezone.now() + timedelta(days=1),
        can_import_sbom=True,
        can_export_sbom=False,
    )
    client = APIClient()
    url = f"/api/ci/projects/{project.pk}/vex-imports/"

    def submit(credential: str):
        return client.post(
            url,
            {
                "asset_id": asset.pk,
                "version_id": version.pk,
                "profile": "vex",
                "file": SimpleUploadedFile(
                    "vex.json",
                    _signed_document(private_key),
                    content_type="application/json",
                ),
            },
            format="multipart",
            HTTP_AUTHORIZATION=f"Bearer {credential}",
        )

    assert submit(sbom_only_token).status_code == 401
    response = submit(token)
    assert response.status_code == 201
    assert response.data["project_id"] == project.pk
    assert response.data["channel"] == "CI"


@pytest.mark.django_db
def test_vex_api_import_review_and_explicit_export(vex_context):
    admin, project, version, asset, private_key, _issuer = vex_context
    client = APIClient()
    client.force_authenticate(admin)
    imported = client.post(
        "/api/inventory/vex/imports/",
        {
            "asset_id": asset.pk,
            "version_id": version.pk,
            "profile": "vex",
            "file": SimpleUploadedFile(
                "provider-vex.json",
                _signed_document(private_key),
                content_type="application/json",
            ),
        },
        format="multipart",
    )
    assert imported.status_code == 201
    statement_id = imported.data["id"]
    details = client.get(f"/api/inventory/vex/imports/{statement_id}/")
    assert details.status_code == 200
    vex_statement_id = details.data["statements"][0]["id"]
    reviewed = client.post(
        f"/api/inventory/vex/statements/{vex_statement_id}/review/",
        {"status": "accepted", "rationale": "Reviewed against the provider advisory."},
        format="json",
    )
    assert reviewed.status_code == 200
    exported = client.post(
        "/api/inventory/vex/export/",
        {
            "confirm": True,
            "project_id": project.pk,
            "version_id": version.pk,
            "statement_ids": [vex_statement_id],
            "profile": "vex",
            "spec_version": "1.7",
        },
        format="json",
    )
    assert exported.status_code == 200
    assert exported["X-VEX-Signature"] == "unsigned"
    assert JsonValidator(SchemaVersion.V1_7).validate_str(exported.content.decode()) is None
