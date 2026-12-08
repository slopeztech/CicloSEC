"""Domain and web service lifecycle and authorization boundaries."""

from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets import web_targets
from ciclosec.assets.models import OpenAPIDocument, WebTarget, WebVerificationEvent
from ciclosec.assets.services import get_asset_coverage
from ciclosec.assets.verification import VerificationError
from ciclosec.mcp.server import get_web_target
from ciclosec.scans.models import ScanRun
from ciclosec.web.models import WebPreferences

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


@pytest.fixture
def operator() -> object:
    return get_user_model().objects.create_user(username="web-operator", is_staff=True)


@pytest.fixture
def api(operator: object) -> APIClient:
    client = APIClient()
    client.force_authenticate(operator)
    return client


def create_target(api: APIClient, kind: str = "domain") -> tuple[int, int]:
    asset = api.post("/api/assets/", {"name": "Web", "kind": kind}, format="json")
    assert asset.status_code == 201
    data = {"asset": asset.data["id"], "host": "www.github.com"}
    if kind == "web_service":
        data.update({"scheme": "https", "port": 443, "path_scope": "/app/"})
    response = api.post("/api/web-targets/", data, format="json")
    assert response.status_code == 201, response.data
    return asset.data["id"], response.data["id"]


def test_api_lifecycle_verification_expiry_edit_history_and_mcp(
    api: APIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset_id, target_id = create_target(api, "web_service")
    path = f"/api/web-targets/{target_id}/"
    assert api.get(path).data["path_scope"] == "/app"
    assert api.post(path + "challenge/", {"method": "dns"}, format="json").status_code == 400
    challenge = api.post(path + "challenge/", {"method": "dns", "confirm": True}, format="json")
    assert challenge.status_code == 200
    token = challenge.data["challenge"]
    monkeypatch.setattr(web_targets, "verify_dns_txt", lambda host, value: value == token)
    result = api.post(path + "verify/", {"confirm": True}, format="json")
    assert result.status_code == 200
    target = WebTarget.objects.get(pk=target_id)
    assert target.is_verified
    assert target.verified_until - target.verified_at == timedelta(days=30)
    detail = get_web_target(asset_id)
    assert detail.verified and token not in detail.model_dump_json()
    history = api.get(path + "history/").data
    assert history["total"] == 2
    assert token not in str(history)
    export = api.get(path + "export/")
    assert export.status_code == 200
    assert "attachment" in export["Content-Disposition"]
    assert token.encode() not in export.content
    assert export.json()["target"]["host"] == "www.github.com"
    target.verified_until = timezone.now() - timedelta(seconds=1)
    target.save(update_fields=["verified_until"])
    assert not api.get(path).data["verified"]
    target.verified_until = timezone.now() + timedelta(days=1)
    target.save(update_fields=["verified_until"])
    response = api.patch(path, {"path_scope": "/other"}, format="json")
    assert response.status_code == 200
    target.refresh_from_db()
    assert not target.is_verified
    assert target.source_revision == 1
    assert target.verified_until is None
    assert WebVerificationEvent.objects.filter(asset_id=asset_id, outcome="source_changed").exists()


@pytest.mark.parametrize("kind", ["domain", "web_service"])
@pytest.mark.django_db(transaction=True)
def test_web_scans_require_verification_and_dispatch(
    api: APIClient, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    asset_id, target_id = create_target(api, kind)
    assert api.post("/api/scans/", {"asset": asset_id}, format="json").status_code == 400
    target = WebTarget.objects.get(pk=target_id)
    target.verified_at = timezone.now()
    target.verified_until = timezone.now() + timedelta(days=1)
    target.save(update_fields=["verified_at", "verified_until"])
    sent: list[int] = []
    monkeypatch.setattr("ciclosec.scans.api.views.scan_web_target_task.delay", sent.append)
    response = api.post("/api/scans/", {"asset": asset_id}, format="json")
    assert response.status_code == 202
    scan = ScanRun.objects.get(asset_id=asset_id)
    assert scan.metadata["web_source"]["target_id"] == target_id
    assert scan.scanner_name == "web-posture"
    assert sent == [scan.pk]
    assert get_asset_coverage()["counts"]["in_progress"] >= 1


def test_verification_source_change_during_network_cannot_authorize(
    api: APIClient, monkeypatch: pytest.MonkeyPatch, operator: object
) -> None:
    asset_id, target_id = create_target(api)
    path = f"/api/web-targets/{target_id}/"
    api.post(path + "challenge/", {"method": "https", "confirm": True}, format="json")

    def change_target(host: str, token: str) -> bool:
        target = WebTarget.objects.get(pk=target_id)
        web_targets.update_web_target(
            target,
            actor_id=operator.pk,
            values={"host": "github.com", "scheme": "", "port": None, "path_scope": ""},
        )
        return True

    monkeypatch.setattr(web_targets, "verify_https_file", change_target)
    result = api.post(path + "verify/", {"confirm": True}, format="json")
    assert result.status_code == 409
    assert not WebTarget.objects.get(pk=target_id).is_verified
    assert WebVerificationEvent.objects.filter(asset_id=asset_id, outcome="stale").exists()


def test_verification_mismatch_unavailable_and_expired_are_audited(
    api: APIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset_id, target_id = create_target(api)
    path = f"/api/web-targets/{target_id}/"
    api.post(path + "challenge/", {"method": "dns", "confirm": True}, format="json")
    monkeypatch.setattr(web_targets, "verify_dns_txt", lambda *_: False)
    assert api.post(path + "verify/", {"confirm": True}, format="json").status_code == 422

    def fail(*args: object) -> bool:
        raise VerificationError("test")

    monkeypatch.setattr(web_targets, "verify_dns_txt", fail)
    assert api.post(path + "verify/", {"confirm": True}, format="json").status_code == 503
    WebTarget.objects.filter(pk=target_id).update(
        challenge_expires_at=timezone.now() - timedelta(seconds=1)
    )
    assert api.post(path + "verify/", {"confirm": True}, format="json").status_code == 409
    assert set(
        WebVerificationEvent.objects.filter(asset_id=asset_id).values_list("outcome", flat=True)
    ) == {"challenge", "mismatch", "error", "stale"}


@pytest.mark.parametrize("method", ["dns", "https"])
@pytest.mark.parametrize(
    ("language", "mismatch", "dns_guidance"),
    [
        ("es", "El valor consultado no coincidió con el desafío actual.", "Los resolvedores DNS"),
        ("en", "The retrieved value did not match the current challenge.", "DNS resolvers"),
    ],
)
def test_dashboard_verification_mismatch_explains_possible_dns_cache(
    api: APIClient, operator: object, monkeypatch: pytest.MonkeyPatch,
    method: str, language: str, mismatch: str, dns_guidance: str,
) -> None:
    asset_id, target_id = create_target(api, "web_service")
    response = api.post(
        f"/api/web-targets/{target_id}/challenge/",
        {"method": method, "confirm": True},
        format="json",
    )
    token = response.data["challenge"]
    monkeypatch.setattr(
        web_targets, f"verify_{'dns_txt' if method == 'dns' else 'https_file'}", lambda *_: False
    )
    WebPreferences.objects.create(user=operator, language=language)
    client = Client()
    client.force_login(operator)
    result = client.post(
        f"/assets/{asset_id}/verification/verify/", {"confirm": "true"}, follow=True
    )
    html = result.content.decode()
    assert result.status_code == 200
    assert mismatch in html
    assert (dns_guidance in html) == (method == "dns")
    target = WebTarget.objects.get(pk=target_id)
    assert target.challenge == token
    assert not target.is_verified
    assert WebVerificationEvent.objects.filter(asset_id=asset_id, outcome="mismatch").exists()


def test_dashboard_create_filter_and_verify(
    operator: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = Client()
    client.force_login(operator)
    response = client.post(
        "/assets/new/?kind=domain",
        {"name": "Public", "environment": "unknown", "exposure": "unknown", "host": "github.com"},
    )
    assert response.status_code == 302
    target = WebTarget.objects.get(asset__name="Public")
    assert client.get("/assets/?kind=domain").status_code == 200
    assert client.get(response.url).status_code == 200
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "Revisar alcance y escanear" in dashboard.content.decode()
    assert (
        client.post(
            f"/assets/{target.asset_id}/verification/challenge/",
            {"method": "dns", "confirm": "true"},
        ).status_code
        == 302
    )
    monkeypatch.setattr(web_targets, "verify_dns_txt", lambda *_: True)
    assert (
        client.post(
            f"/assets/{target.asset_id}/verification/verify/", {"confirm": "true"}
        ).status_code
        == 302
    )
    target.refresh_from_db()
    assert target.is_verified


def test_readers_cannot_request_verification(api: APIClient) -> None:
    _, target_id = create_target(api)
    reader = get_user_model().objects.create_user(username="reader")
    api.force_authenticate(reader)
    assert api.get(f"/api/web-targets/{target_id}/").status_code == 200
    assert (
        api.post(
            f"/api/web-targets/{target_id}/challenge/",
            {"method": "dns", "confirm": True},
            format="json",
        ).status_code
        == 403
    )


def test_openapi_upload_is_private_versioned_and_rejects_external_refs(api: APIClient) -> None:
    _, target_id = create_target(api, "web_service")
    endpoint = f"/api/web-targets/{target_id}/openapi/"
    content = b'{"openapi":"3.0.3","info":{"title":"Private text","version":"1"},"paths":{}}'
    response = api.post(
        endpoint,
        {"confirm": "true", "source_revision": 0, "file": SimpleUploadedFile("api.json", content)},
        format="multipart",
    )
    assert response.status_code == 200
    metadata = api.get(endpoint)
    assert metadata.data["present"] and metadata.data["current_scope"]
    assert "Private text" not in str(metadata.data)
    doc = OpenAPIDocument.objects.get(target_id=target_id)
    assert bytes(doc.content) == content
    malicious = (
        b'{"openapi":"3.0.3","info":{"title":"x","version":"1"},'
        b'"paths":{},"components":{"schemas":{"X":{"$ref":"https://example.com/a"}}}}'
    )
    assert api.post(
        endpoint,
        {
            "confirm": "true",
            "source_revision": 0,
            "file": SimpleUploadedFile("bad.json", malicious),
        },
        format="multipart",
    ).status_code == 400
    assert bytes(OpenAPIDocument.objects.get(pk=doc.pk).content) == content
    assert api.patch(
        f"/api/web-targets/{target_id}/", {"path_scope": "/changed"}, format="json"
    ).status_code == 200
    assert not api.get(endpoint).data["current_scope"]
    assert api.post(
        endpoint, {"confirm": True, "operation": "delete", "source_revision": 0}, format="json"
    ).status_code == 409
    assert api.post(
        endpoint, {"confirm": True, "operation": "delete", "source_revision": 1}, format="json"
    ).status_code == 200
    assert not OpenAPIDocument.objects.filter(target_id=target_id).exists()
    reader = get_user_model().objects.create_user(username="openapi-reader")
    api.force_authenticate(reader)
    assert api.get(endpoint).status_code == 403
    reader.is_staff = True
    reader.is_active = False
    reader.save(update_fields=["is_staff", "is_active"])
    assert api.get(endpoint).status_code == 403


def test_invalid_scope_and_untrusted_proof_fields_are_rejected(api: APIClient) -> None:
    asset = api.post("/api/assets/", {"name": "Bad", "kind": "web_service"}, format="json")
    response = api.post(
        "/api/web-targets/",
        {
            "asset": asset.data["id"],
            "host": "127.0.0.1",
            "scheme": "https",
            "port": 443,
            "path_scope": "/",
            "verified_until": "2099-01-01T00:00:00Z",
        },
        format="json",
    )
    assert response.status_code == 400
    assert not WebTarget.objects.filter(asset_id=asset.data["id"]).exists()


def test_replaced_challenge_cannot_authorize_in_flight_result(
    api: APIClient, monkeypatch: pytest.MonkeyPatch, operator: object
) -> None:
    _, target_id = create_target(api)
    target = WebTarget.objects.get(pk=target_id)
    path = f"/api/web-targets/{target_id}/"
    api.post(path + "challenge/", {"method": "dns", "confirm": True}, format="json")

    def replace_challenge(host: str, token: str) -> bool:
        web_targets.create_web_challenge(asset_id=target.asset_id, actor=operator, method="dns")
        return True

    monkeypatch.setattr(web_targets, "verify_dns_txt", replace_challenge)
    assert api.post(path + "verify/", {"confirm": True}, format="json").status_code == 409
    target.refresh_from_db()
    assert not target.is_verified


def test_revoked_operator_cannot_commit_verification_after_network(
    api: APIClient, monkeypatch: pytest.MonkeyPatch, operator: object
) -> None:
    _, target_id = create_target(api)
    path = f"/api/web-targets/{target_id}/"
    api.post(path + "challenge/", {"method": "dns", "confirm": True}, format="json")

    def revoke(host: str, token: str) -> bool:
        get_user_model().objects.filter(pk=operator.pk).update(is_staff=False)
        return True

    monkeypatch.setattr(web_targets, "verify_dns_txt", revoke)
    assert api.post(path + "verify/", {"confirm": True}, format="json").status_code == 403
    assert not WebTarget.objects.get(pk=target_id).is_verified
