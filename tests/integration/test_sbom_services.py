"""CycloneDX services are inventoried without probing their declared endpoints."""

import json
import socket
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import Client
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset
from ciclosec.assets.portfolio import save_project, set_group_grant
from ciclosec.common.models import ConfigurationState
from ciclosec.inventory.models import (
    SBOMDocument,
    SBOMService,
    SBOMServiceDataFlow,
    SBOMServiceEndpoint,
)
from ciclosec.inventory.sbom import ingest_sbom, parse_sbom
from ciclosec.mcp import server as mcp_server
from ciclosec.scans.models import ScanRun

FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"


def _service_payload() -> dict[str, object]:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    payload["services"] = [
        {
            "bom-ref": "service-auth",
            "name": "Authentication API",
            "provider": {
                "name": "Example Provider",
                "url": ["https://provider.example.test"],
            },
            "group": "platform",
            "version": "2.1",
            "description": "Internal identity service.",
            "endpoints": ["https://auth.example.test/v1?token=hidden"],
            "authenticated": True,
            "x-trust-boundary": True,
            "data": [
                {
                    "flow": "inbound",
                    "classification": "PII",
                    "source": ["pkg-flask"],
                    "destination": ["service-auth"],
                }
            ],
        }
    ]
    return payload


@pytest.fixture
def successful_scan() -> ScanRun:
    asset = Asset.objects.create(name="service-inventory-app", kind=Asset.Kind.REPOSITORY)
    return ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )


@pytest.mark.django_db
def test_cyclonedx_service_fields_and_flows_are_normalized_and_preserved(
    successful_scan: ScanRun,
) -> None:
    payload = _service_payload()

    parsed = parse_sbom(SBOMDocument.Format.CYCLONEDX, payload)
    document = ingest_sbom(successful_scan, SBOMDocument.Format.CYCLONEDX, payload)

    assert len(parsed.services) == 1
    service = SBOMService.objects.get(sbom_document=document, bom_ref="service-auth")
    assert service.provider_name == "Example Provider"
    assert service.authenticated is True
    assert service.x_trust_boundary is True
    assert SBOMServiceEndpoint.objects.filter(
        service=service,
        uri="https://auth.example.test/v1?token=hidden",
    ).count() == 1
    flow = SBOMServiceDataFlow.objects.get(service=service)
    assert flow.flow == "inbound"
    assert flow.classification == "PII"
    assert flow.source_refs == ["pkg-flask"]
    assert flow.destination_refs == ["service-auth"]
    assert document.payload["services"] == payload["services"]
    assert json.loads(mcp_server.list_sbom_services(successful_scan.asset_id).model_dump_json())[
        "items"
    ][0]["endpoints"] == []
    replacement = ingest_sbom(
        successful_scan,
        SBOMDocument.Format.CYCLONEDX,
        {**payload, "services": []},
    )
    assert replacement.pk == document.pk
    assert not SBOMService.objects.filter(sbom_document=document).exists()
    assert not SBOMServiceEndpoint.objects.filter(service__sbom_document=document).exists()
    assert not SBOMServiceDataFlow.objects.filter(service__sbom_document=document).exists()


@pytest.mark.django_db
def test_ingesting_declared_service_endpoints_never_makes_network_calls(
    monkeypatch: pytest.MonkeyPatch,
    successful_scan: ScanRun,
) -> None:
    def reject_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("SBOM ingestion must not contact declared endpoints.")

    monkeypatch.setattr(socket, "create_connection", reject_network)
    monkeypatch.setattr(socket, "getaddrinfo", reject_network)
    monkeypatch.setattr(socket.socket, "connect", reject_network)

    ingest_sbom(successful_scan, SBOMDocument.Format.CYCLONEDX, _service_payload())


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_service_api_redacts_endpoints_and_requires_export_grant_to_reveal_them() -> None:
    admin = get_user_model().objects.create_superuser(username="service-admin")
    reader = get_user_model().objects.create_user(username="service-reader")
    group = Group.objects.create(name="service-readers")
    reader.groups.add(group)
    project = save_project(
        actor_id=admin.pk,
        name="Service project",
        parent_id=None,
        archived=False,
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
        name="service-api-app",
        kind=Asset.Kind.REPOSITORY,
        project=project,
    )
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="fixture-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    document = ingest_sbom(
        scan,
        SBOMDocument.Format.CYCLONEDX,
        _service_payload(),
    )
    ConfigurationState.objects.update_or_create(
        pk=1,
        defaults={"overrides": {"access.project_isolation_enabled": True}},
    )
    client = APIClient()
    client.force_authenticate(reader)

    response = client.get(
        "/api/inventory/services/",
        {"asset_id": asset.pk, "scan_run_id": scan.pk},
    )
    assert response.status_code == 200
    service_data = response.data["items"][0]
    assert response.data["sbom_document_id"] == document.pk
    assert service_data["endpoint_count"] == 1
    assert service_data["endpoints"] == []
    assert service_data["endpoints_redacted"] is True
    assert service_data["provider_url_count"] == 1
    assert service_data["provider_urls"] == []
    assert service_data["data_flows"][0]["source_refs"] == ["pkg-flask"]
    assert "token=hidden" not in str(response.data)
    assert client.get(
        "/api/inventory/services/",
        {
            "asset_id": asset.pk,
            "scan_run_id": scan.pk,
            "include_endpoints": "true",
        },
    ).status_code == 403
    web_client = Client()
    web_client.force_login(reader)
    web_page = web_client.get("/sbom/", {"asset": asset.pk, "scan_id": scan.pk})
    assert web_page.status_code == 200
    assert b"Authentication API" in web_page.content
    assert b"token=hidden" not in web_page.content

    set_group_grant(
        actor_id=admin.pk,
        project_id=project.pk,
        group_id=group.pk,
        can_read=True,
        can_operate=False,
        can_export_sbom=True,
    )
    revealed = client.get(
        "/api/inventory/services/",
        {
            "asset_id": asset.pk,
            "scan_run_id": scan.pk,
            "include_endpoints": "true",
        },
    )
    assert revealed.status_code == 200
    assert revealed.data["items"][0]["endpoints"] == [
        "https://auth.example.test/v1?token=hidden"
    ]
    assert revealed.data["items"][0]["provider_urls"] == [
        "https://provider.example.test"
    ]
    web_page_with_export = web_client.get(
        "/sbom/", {"asset": asset.pk, "scan_id": scan.pk}
    )
    assert b"token=hidden" not in web_page_with_export.content
    assert b"include_endpoints=true" in web_page_with_export.content
