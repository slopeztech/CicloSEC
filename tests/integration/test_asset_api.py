"""Authenticated asset configuration API tests."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest
from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.db import DatabaseError, IntegrityError, close_old_connections, connection, transaction
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, ContainerImage, Repository
from ciclosec.findings.models import Finding
from ciclosec.inventory.models import SBOMDocument
from ciclosec.inventory.sbom import ingest_sbom
from ciclosec.scans.models import ScanRun, ScanSchedule

SBOM_FIXTURE = Path(__file__).parents[1] / "fixtures" / "sbom" / "cyclonedx-1.7.json"


@pytest.fixture
def api_client() -> APIClient:
    return APIClient()


@pytest.fixture
def authenticated_client(api_client: APIClient) -> APIClient:
    user_model = get_user_model()
    user = user_model.objects.create_user(username="ciclosec-test", is_staff=True)
    api_client.force_authenticate(user=user)
    return api_client


@pytest.mark.django_db
def test_asset_endpoints_require_authentication(api_client: APIClient) -> None:
    response = api_client.get("/api/assets/")

    assert response.status_code in {401, 403}


@pytest.mark.django_db
def test_asset_scan_and_finding_api_responses_are_not_cacheable() -> None:
    reader = get_user_model().objects.create_user(username="cache-reader")
    client = APIClient()
    client.force_authenticate(reader)
    asset = Asset.objects.create(name="sensitive-inventory", kind=Asset.Kind.REPOSITORY)
    repository = Repository.objects.create(asset=asset, owner="example", repository_name="repo")
    image_asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    image = ContainerImage.objects.create(asset=image_asset, image_reference="example:local")
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    finding = Finding.objects.create(
        scan_run=scan,
        asset=asset,
        source=Finding.Source.TRIVY,
        kind=Finding.Kind.SECRET,
        fingerprint="a" * 64,
    )
    for path in (
        "/api/assets/",
        f"/api/assets/{asset.pk}/",
        f"/api/assets/{asset.pk}/sbom/",
        "/api/repositories/",
        f"/api/repositories/{repository.pk}/",
        "/api/container-images/",
        f"/api/container-images/{image.pk}/",
        "/api/scans/",
        f"/api/scans/{scan.pk}/",
        "/api/findings/",
        f"/api/findings/{finding.pk}/",
    ):
        response = client.get(path)
        assert response.status_code == 200
        assert "no-store" in response["Cache-Control"]
        assert "private" in response["Cache-Control"]
    denied = client.post("/api/assets/", {"name": "new", "kind": "repository"}, format="json")
    assert denied.status_code == 403
    assert "no-store" in denied["Cache-Control"]
    assert "private" in denied["Cache-Control"]
    missing = client.get("/api/assets/999999/")
    assert missing.status_code == 404
    assert "no-store" in missing["Cache-Control"]
    anonymous = APIClient().get("/api/scans/")
    assert anonymous.status_code in {401, 403}
    assert "no-store" in anonymous["Cache-Control"]


@pytest.mark.django_db
@pytest.mark.parametrize("role", ["reader", "operator", "inactive"])
def test_asset_source_permissions_distinguish_reads_writes_and_deletes(role: str) -> None:
    user = get_user_model().objects.create_user(
        username=role, is_staff=role == "operator", is_active=role != "inactive"
    )
    client = APIClient()
    client.force_authenticate(user=user)
    repo_asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
    repo = Repository.objects.create(asset=repo_asset, owner="example", repository_name="repo")
    image_asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    image = ContainerImage.objects.create(asset=image_asset, image_reference="example:local")

    for path in (
        f"/api/assets/{repo_asset.pk}/",
        f"/api/repositories/{repo.pk}/",
        f"/api/container-images/{image.pk}/",
    ):
        assert client.get(path).status_code == (403 if role == "inactive" else 200)
        assert client.delete(path, {"confirm": True}, format="json").status_code == 403
    expected = 200 if role == "operator" else 403
    assert (
        client.patch(
            f"/api/assets/{repo_asset.pk}/", {"name": "updated"}, format="json"
        ).status_code
        == expected
    )
    assert (
        client.patch(f"/api/repositories/{repo.pk}/", {"ref": "release"}, format="json").status_code
        == expected
    )
    assert (
        client.patch(
            f"/api/container-images/{image.pk}/",
            {"image_reference": "example:updated"},
            format="json",
        ).status_code
        == expected
    )
    assert client.post(
        "/api/assets/", {"name": "new", "kind": "repository"}, format="json"
    ).status_code == (201 if role == "operator" else 403)


def asset_write_case(resource: str, operation: str) -> tuple[str, str, dict[str, object]]:
    if resource == "asset":
        if operation == "create":
            return "post", "/api/assets/", {"name": "new-asset", "kind": "repository"}
        asset = Asset.objects.create(name="original", kind=Asset.Kind.REPOSITORY)
        if operation == "replace":
            return "put", f"/api/assets/{asset.pk}/", {"name": "changed", "kind": "repository"}
        return "patch", f"/api/assets/{asset.pk}/", {"name": "changed"}
    kind = Asset.Kind.REPOSITORY if resource == "repository" else Asset.Kind.CONTAINER_IMAGE
    asset = Asset.objects.create(name="original", kind=kind)
    if resource == "repository":
        if operation == "create":
            return (
                "post",
                "/api/repositories/",
                {
                    "asset": asset.pk,
                    "owner": "example",
                    "repository_name": "repo",
                },
            )
        source = Repository.objects.create(
            asset=asset, owner="example", repository_name="repo", source_revision=3
        )
        return "patch", f"/api/repositories/{source.pk}/", {"ref": "release"}
    if operation == "create":
        return (
            "post",
            "/api/container-images/",
            {
                "asset": asset.pk,
                "image_reference": "example:local",
            },
        )
    image = ContainerImage.objects.create(
        asset=asset,
        image_reference="example:local",
        resolved_digest="sha256:" + "a" * 64,
        digest_resolved_at=timezone.now(),
        source_revision=3,
    )
    return "patch", f"/api/container-images/{image.pk}/", {"image_reference": "example:new"}


def asset_snapshot() -> tuple[list[dict], list[dict], list[dict]]:
    return tuple(
        list(model.objects.order_by("pk").values()) for model in (Asset, Repository, ContainerImage)
    )


@pytest.mark.django_db
@pytest.mark.parametrize("resource", ["asset", "repository", "image"])
@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize("revoked_field", ["is_staff", "is_active"])
def test_asset_write_rechecks_stale_actor(
    resource: str, operation: str, revoked_field: str
) -> None:
    actor = get_user_model().objects.create_user(username="stale-operator", is_staff=True)
    client = APIClient()
    client.force_authenticate(actor)
    method, path, data = asset_write_case(resource, operation)
    before = asset_snapshot()
    get_user_model().objects.filter(pk=actor.pk).update(**{revoked_field: False})
    response = getattr(client, method)(path, data, format="json")
    assert response.status_code == 403
    assert response.data["code"] == "operator_permission_revoked"
    assert asset_snapshot() == before
    assert not LogEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    ("channel", "resource", "operation"),
    [
        ("api", resource, operation)
        for resource in ("asset", "repository", "image")
        for operation in ("create", "update")
    ]
    + [
        ("api", "asset", "replace"),
        ("web", "repository", "create"),
        ("web", "repository", "update"),
        ("web", "image", "create"),
        ("web", "image", "update"),
    ],
)
def test_asset_write_blocks_on_concurrent_revocation(
    channel: str, resource: str, operation: str
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent role revocation requires PostgreSQL")
    actor = get_user_model().objects.create_user(username="revoked-operator", is_staff=True)
    client = APIClient() if channel == "api" else Client()
    client.force_login(actor)
    if channel == "api":
        method, path, data = asset_write_case(resource, operation)
    else:
        kind = "repository" if resource == "repository" else "container_image"
        data = {"name": "changed", "environment": "local", "exposure": "internal", "enabled": "on"}
        if resource == "repository":
            data.update({"owner": "example", "repository_name": "repo", "ref": "release"})
        else:
            data["image_reference"] = "example:new"
        if operation == "create":
            path = f"/assets/new/?kind={kind}"
        else:
            asset = Asset.objects.create(name="original", kind=kind)
            if resource == "repository":
                Repository.objects.create(
                    asset=asset, owner="example", repository_name="repo", source_revision=3
                )
            else:
                ContainerImage.objects.create(
                    asset=asset,
                    image_reference="example:local",
                    resolved_digest="sha256:" + "a" * 64,
                    digest_resolved_at=timezone.now(),
                    source_revision=3,
                )
            path = f"/assets/{asset.pk}/edit/"
        method = "post"
    before = asset_snapshot()
    locked, attempted, release = Event(), Event(), Event()

    def revoke() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                user = get_user_model().objects.select_for_update().get(pk=actor.pk)
                user.is_staff = False
                user.save(update_fields=["is_staff"])
                locked.set()
                if not release.wait(15):
                    raise TimeoutError("Asset write did not reach authorization lock")
        finally:
            connection.close()

    def submit() -> int:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and "auth_user" in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                if channel == "api":
                    response = getattr(client, method)(path, data, format="json")
                    assert response.data["code"] == "operator_permission_revoked"
                else:
                    response = client.post(path, data)
                    assert (
                        "La cuenta ya no tiene permisos de operador." in response.content.decode()
                    )
                return response.status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        revocation = executor.submit(revoke)
        try:
            assert locked.wait(15)
            action = executor.submit(submit)
            assert attempted.wait(15)
            assert not action.done()
        finally:
            release.set()
        revocation.result(timeout=15)
        assert action.result(timeout=15) == 403
    assert asset_snapshot() == before


@pytest.mark.django_db(transaction=True)
def test_asset_write_finishes_before_later_revocation() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent role revocation requires PostgreSQL")
    actor = get_user_model().objects.create_user(username="operator-first", is_staff=True)
    client = APIClient()
    client.force_login(actor)
    locked, attempted, release = Event(), Event(), Event()

    def submit() -> int:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                result = execute(sql, params, many, context)
                if "FOR UPDATE" in sql and "auth_user" in sql:
                    locked.set()
                    if not release.wait(15):
                        raise TimeoutError("Revocation did not reach user update")
                return result

            with connection.execute_wrapper(observe):
                return client.post(
                    "/api/assets/", {"name": "accepted", "kind": "repository"}, format="json"
                ).status_code
        finally:
            connection.close()

    def revoke() -> None:
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if sql.startswith('UPDATE "auth_user"'):
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                get_user_model().objects.filter(pk=actor.pk).update(is_staff=False)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        action = executor.submit(submit)
        try:
            assert locked.wait(15)
            revocation = executor.submit(revoke)
            assert attempted.wait(15)
            assert not revocation.done()
        finally:
            release.set()
        assert action.result(timeout=15) == 201
        revocation.result(timeout=15)
    assert Asset.objects.filter(name="accepted").exists()
    actor.refresh_from_db()
    assert not actor.is_staff


@pytest.mark.django_db
def test_asset_writes_require_csrf_for_session_authentication() -> None:
    actor = get_user_model().objects.create_user(username="csrf-operator", is_staff=True)
    client = Client(enforce_csrf_checks=True)
    client.force_login(actor)
    data = {
        "name": "synthetic",
        "environment": "local",
        "exposure": "internal",
        "enabled": "on",
        "owner": "example",
        "repository_name": "repo",
        "ref": "main",
    }
    assert client.post("/assets/new/?kind=repository", data).status_code == 403
    api = APIClient(enforce_csrf_checks=True)
    api.force_login(actor)
    assert (
        api.post(
            "/api/assets/", {"name": "synthetic", "kind": "repository"}, format="json"
        ).status_code
        == 403
    )
    assert not Asset.objects.exists()


@pytest.mark.django_db
def test_active_superuser_without_staff_can_create_and_update_asset() -> None:
    actor = get_user_model().objects.create_user(username="superuser", is_superuser=True)
    client = APIClient()
    client.force_authenticate(actor)
    response = client.post(
        "/api/assets/", {"name": "synthetic", "kind": "repository"}, format="json"
    )
    assert response.status_code == 201
    assert (
        client.patch(
            f"/api/assets/{response.data['id']}/", {"name": "changed"}, format="json"
        ).status_code
        == 200
    )


@pytest.mark.django_db
@pytest.mark.parametrize("resource", ["asset", "repository", "image"])
@pytest.mark.parametrize("operation", ["create", "update"])
def test_asset_api_records_redacted_write_audit(resource: str, operation: str) -> None:
    actor = get_user_model().objects.create_user(username="audit-operator", is_staff=True)
    client = APIClient()
    client.force_authenticate(actor)
    method, path, data = asset_write_case(resource, operation)
    if resource == "asset":
        data["name"] = "private-asset-name"
    elif resource == "repository":
        data["owner" if operation == "create" else "ref"] = "private-repository-value"
    else:
        data["image_reference"] = "private-image:local"
    response = getattr(client, method)(path, data, format="json")
    assert response.status_code == (201 if operation == "create" else 200)
    event = LogEntry.objects.get()
    assert event.user_id == actor.pk
    assert event.action_flag == (ADDITION if operation == "create" else CHANGE)
    assert event.object_id == str(response.data["id"])
    assert (
        event.content_type.model
        == {
            "asset": "asset",
            "repository": "repository",
            "image": "containerimage",
        }[resource]
    )
    assert "private" not in event.object_repr
    assert "private" not in event.change_message
    assert "API" in event.change_message


@pytest.mark.django_db
@pytest.mark.parametrize("error_type", [DatabaseError, IntegrityError])
@pytest.mark.parametrize("operation", ["create", "update"])
def test_asset_api_write_rolls_back_if_audit_fails(
    monkeypatch: pytest.MonkeyPatch, error_type: type[DatabaseError], operation: str
) -> None:
    actor = get_user_model().objects.create_user(username="audit-operator", is_staff=True)
    client = APIClient()
    client.force_authenticate(actor)
    method, path, data = asset_write_case("repository", operation)
    before = asset_snapshot()

    def fail_audit(**_kwargs: object) -> None:
        raise error_type("audit unavailable")

    monkeypatch.setattr(LogEntry.objects, "create", fail_audit)
    with pytest.raises(error_type, match="audit unavailable"):
        getattr(client, method)(path, data, format="json")
    assert asset_snapshot() == before
    assert not LogEntry.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize("resource", ["asset", "repository", "image"])
def test_superuser_deletion_requires_confirmation_and_records_redacted_audit(resource: str) -> None:
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client = APIClient()
    client.force_authenticate(user=user)
    if resource == "asset":
        obj = Asset.objects.create(name="private-asset-name", kind=Asset.Kind.REPOSITORY)
        path = f"/api/assets/{obj.pk}/"
    elif resource == "repository":
        asset = Asset.objects.create(name="repo", kind=Asset.Kind.REPOSITORY)
        obj = Repository.objects.create(asset=asset, owner="private-owner", repository_name="repo")
        path = f"/api/repositories/{obj.pk}/"
    else:
        asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
        obj = ContainerImage.objects.create(asset=asset, image_reference="private:local")
        path = f"/api/container-images/{obj.pk}/"
    obj_id = obj.pk
    assert client.delete(path, {}, format="json").status_code == 400
    assert type(obj).objects.filter(pk=obj_id).exists()
    assert not LogEntry.objects.exists()
    assert client.delete(path, {"confirm": True}, format="json").status_code == 204
    assert not type(obj).objects.filter(pk=obj_id).exists()
    event = LogEntry.objects.get()
    assert event.user_id == user.pk
    assert event.object_id == str(obj_id)
    assert event.action_flag == DELETION
    assert "private" not in event.object_repr
    assert "private" not in event.change_message


@pytest.mark.django_db
def test_superuser_deletion_rejects_protected_history() -> None:
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client = APIClient()
    client.force_authenticate(user=user)
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    ScanRun.objects.create(asset=asset, scanner_name="test")
    assert (
        client.delete(f"/api/assets/{asset.pk}/", {"confirm": True}, format="json").status_code
        == 409
    )
    assert Asset.objects.filter(pk=asset.pk).exists()
    assert not LogEntry.objects.exists()


@pytest.mark.django_db
def test_superuser_deletion_rolls_back_if_audit_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client = APIClient()
    client.force_authenticate(user=user)
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)

    def fail_audit(**kwargs: object) -> None:
        raise DatabaseError("audit unavailable")

    monkeypatch.setattr(LogEntry.objects, "create", fail_audit)
    with pytest.raises(DatabaseError, match="audit unavailable"):
        client.delete(f"/api/assets/{asset.pk}/", {"confirm": True}, format="json")
    assert Asset.objects.filter(pk=asset.pk).exists()


@pytest.mark.django_db
def test_deletion_rechecks_revoked_superuser_in_database() -> None:
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client = APIClient()
    client.force_authenticate(user=user)
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    get_user_model().objects.filter(pk=user.pk).update(is_superuser=False)

    assert (
        client.delete(f"/api/assets/{asset.pk}/", {"confirm": True}, format="json").status_code
        == 403
    )
    assert Asset.objects.filter(pk=asset.pk).exists()
    assert not LogEntry.objects.exists()


@pytest.mark.django_db
def test_superuser_deletion_requires_csrf_for_session_authentication() -> None:
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client = APIClient(enforce_csrf_checks=True)
    client.force_login(user)
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    assert (
        client.delete(f"/api/assets/{asset.pk}/", {"confirm": True}, format="json").status_code
        == 403
    )
    assert Asset.objects.filter(pk=asset.pk).exists()


@pytest.mark.django_db(transaction=True)
def test_deletion_serializes_with_superuser_revocation() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Row locking requires PostgreSQL")
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    locked, attempted, release = Event(), Event(), Event()

    def revoke() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                actor = get_user_model().objects.select_for_update().get(pk=user.pk)
                actor.is_superuser = False
                actor.save(update_fields=["is_superuser"])
                locked.set()
                if not release.wait(10):
                    raise TimeoutError("Deletion did not reach the authorization lock")
        finally:
            connection.close()

    def delete() -> int:
        close_old_connections()
        try:
            client = APIClient()
            client.force_authenticate(user=user)

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and "auth_user" in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                return client.delete(
                    f"/api/assets/{asset.pk}/", {"confirm": True}, format="json"
                ).status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        revocation = executor.submit(revoke)
        try:
            assert locked.wait(10)
            deletion = executor.submit(delete)
            assert attempted.wait(10)
            assert not deletion.done()
        finally:
            release.set()
        revocation.result(timeout=10)
        assert deletion.result(timeout=10) == 403
    assert Asset.objects.filter(pk=asset.pk).exists()
    assert not LogEntry.objects.exists()


@pytest.mark.django_db
def test_openapi_contract_and_docs_are_available(
    api_client: APIClient,
) -> None:
    contract = api_client.get("/api/openapi.json")
    docs = api_client.get("/api/docs/")

    assert contract.status_code == 200
    document = contract.json()
    assert document["openapi"] == "3.0.3"
    assert "/api/findings/{id}/decision/" in document["paths"]
    assert "post" in document["paths"]["/api/scans/{id}/cancel-web/"]
    assert {"get", "post"} <= document["paths"]["/api/assets/{id}/scan-schedule/"].keys()
    assert docs.status_code == 200
    assert b"/api/openapi.json" in docs.content


@pytest.mark.django_db
def test_openapi_covers_router_operations_and_security(api_client: APIClient) -> None:
    import re

    from drf_spectacular.validation import validate_schema

    from ciclosec.project.urls import router

    document = api_client.get("/api/openapi.json").json()
    validate_schema(document)
    for route in router.urls:
        pattern = route.pattern.regex.pattern
        if "(?P<format>" in pattern or not getattr(route.callback, "actions", None):
            continue
        pattern = pattern.removeprefix("^").removesuffix("$").replace("\\/", "/")
        pattern = re.sub(r"\(\?P<([^>]+)>[^)]+\)", r"{\1}", pattern)
        path = "/api/" + pattern.replace("{pk}", "{id}")
        assert path in document["paths"]
        assert set(route.callback.actions) - {"head"} <= document["paths"][path].keys()
    assert document["components"]["securitySchemes"]["cookieAuth"]["in"] == "cookie"
    assert document["components"]["securitySchemes"]["basicAuth"]["scheme"] == "basic"
    assert "202" in document["paths"]["/api/scans/"]["post"]["responses"]
    assert "ip_address" in next(
        p for p in document["paths"]["/api/assets/"]["get"]["parameters"] if p["name"] == "kind"
    )["schema"]["enum"]
    assert "/api/intelligence/sync/" in document["paths"]
    assert "/api/configuration/" in document["paths"]
    assert "/api/navigation-counts/" in document["paths"]
    assert "202" not in document["paths"]["/api/scans/{id}/cancel-queued/"]["post"]["responses"]
    assert "202" in document["paths"]["/api/scans/{id}/cancel-web/"]["post"]["responses"]

    def response_schema(path: str) -> dict:
        return document["paths"][path]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["schema"]

    assert set(response_schema("/api/scans/queue-status/")["required"]) == {
        "queued_count", "queued_limit", "running_count", "running_limit",
        "delivery_uncertain_count", "queue_full",
    }
    assert set(
        response_schema("/api/scans/{id}/ports/")["properties"]["items"]["items"]["required"]
    ) == {"port", "state", "service", "product", "version", "detection"}
    assert "scope" in response_schema("/api/ip-targets/{id}/history/{event_id}/")["required"]
    assert "sbom_checksum_sha256" in response_schema("/api/assets/{id}/sbom/")["required"]


@pytest.mark.django_db
def test_asset_api_limit_offset_pagination_is_bounded_and_filterable(
    authenticated_client: APIClient,
) -> None:
    for index in range(6):
        Asset.objects.create(
            name=f"asset-{index}",
            kind=Asset.Kind.REPOSITORY,
            enabled=index % 2 == 0,
        )

    response = authenticated_client.get(
        "/api/assets/?limit=2&offset=2&kind=repository&enabled=true&search=asset"
    )

    assert response.status_code == 200
    assert response.data["total"] == 3
    assert response.data["limit"] == 2
    assert response.data["offset"] == 2
    assert len(response.data["items"]) == 1
    assert response.data["items"][0]["name"] == "asset-4"

    invalid = authenticated_client.get("/api/assets/?limit=101&offset=-1")
    assert invalid.status_code == 400


@pytest.mark.django_db
def test_authenticated_client_can_create_and_retrieve_asset(
    authenticated_client: APIClient,
) -> None:
    response = authenticated_client.post(
        "/api/assets/",
        {
            "name": "backend",
            "kind": Asset.Kind.REPOSITORY,
            "environment": Asset.Environment.PRODUCTION,
            "exposure": Asset.Exposure.INTERNET_FACING,
        },
        format="json",
    )

    assert response.status_code == 201
    asset_id = response.data["id"]
    detail = authenticated_client.get(f"/api/assets/{asset_id}/")
    assert detail.status_code == 200
    assert detail.data["name"] == "backend"


@pytest.mark.django_db
def test_repository_api_rejects_an_environment_value_as_a_credential(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)

    response = authenticated_client.post(
        "/api/repositories/",
        {
            "asset": asset.pk,
            "owner": "ciclogreen",
            "repository_name": "backend",
            "credential_env": "ghp-not-a-variable-name",
        },
        format="json",
    )

    assert response.status_code == 400
    assert Repository.objects.count() == 0


@pytest.mark.django_db
def test_repository_api_rejects_unapproved_credential_variable(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    response = authenticated_client.post(
        "/api/repositories/",
        {
            "asset": asset.pk,
            "owner": "example",
            "repository_name": "backend",
            "credential_env": "CICLOSEC_DJANGO_SECRET_KEY",
        },
        format="json",
    )
    assert response.status_code == 400
    assert "credential_env" in response.data
    assert not Repository.objects.exists()


@pytest.mark.django_db
def test_repository_api_accepts_configured_credentials_and_rejects_forbidden_patch(
    authenticated_client: APIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from django.conf import settings

    monkeypatch.setattr(settings.CICLOSEC_CONFIG.github, "allowed_credential_envs", ["REPO_TOKEN"])
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    response = authenticated_client.post(
        "/api/repositories/",
        {
            "asset": asset.pk,
            "owner": "example",
            "repository_name": "backend",
            "credential_env": "REPO_TOKEN",
        },
        format="json",
    )
    assert response.status_code == 201
    source = Repository.objects.get(asset=asset)
    original_revision = source.source_revision
    denied = authenticated_client.patch(
        f"/api/repositories/{source.pk}/",
        {"credential_env": "CICLOSEC_DATABASE_URL"},
        format="json",
    )
    assert denied.status_code == 400
    source.refresh_from_db()
    assert source.credential_env == "REPO_TOKEN"
    assert source.source_revision == original_revision
    assert (
        authenticated_client.patch(
            f"/api/repositories/{source.pk}/", {"credential_env": ""}, format="json"
        ).status_code
        == 200
    )


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_scan_request_rejects_existing_unapproved_credential(
    authenticated_client: APIClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from django.conf import settings

    monkeypatch.setattr(settings.CICLOSEC_CONFIG.scanning.execution, "allow_on_demand", True)
    monkeypatch.setattr(
        settings.CICLOSEC_CONFIG.scanning.execution,
        "allow_repository_scanners_with_network",
        True,
    )
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(
        asset=asset,
        owner="example",
        repository_name="backend",
        credential_env="CICLOSEC_DATABASE_URL",
    )
    response = authenticated_client.post("/api/scans/", {"asset": asset.pk}, format="json")
    assert response.status_code == 400
    schedule = authenticated_client.post(
        f"/api/assets/{asset.pk}/scan-schedule/",
        {"enabled": True, "confirm": True, "source_fingerprint": "synthetic"},
        format="json",
    )
    assert schedule.status_code == 400
    assert not ScanRun.objects.exists()
    assert not ScanSchedule.objects.exists()


@pytest.mark.django_db
def test_repository_api_rejects_container_asset_mismatch(
    authenticated_client: APIClient,
) -> None:
    image = Asset.objects.create(name="api", kind=Asset.Kind.CONTAINER_IMAGE)

    response = authenticated_client.post(
        "/api/repositories/",
        {
            "asset": image.pk,
            "owner": "ciclogreen",
            "repository_name": "backend",
        },
        format="json",
    )

    assert response.status_code == 400
    assert Repository.objects.count() == 0


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("field", "value"),
    [("owner", "../invalid"), ("repository_name", "bad/name"), ("ref", "-invalid")],
)
def test_repository_api_rejects_unscannable_sources(
    authenticated_client: APIClient, field: str, value: str
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    data = {"asset": asset.pk, "owner": "example", "repository_name": "backend", "ref": "main"}
    data[field] = value

    response = authenticated_client.post("/api/repositories/", data, format="json")

    assert response.status_code == 400
    assert not Repository.objects.exists()


@pytest.mark.django_db
def test_repository_api_validates_partial_updates_against_existing_source(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    source = Repository.objects.create(asset=asset, owner="example", repository_name="backend")

    valid = authenticated_client.patch(
        f"/api/repositories/{source.pk}/", {"ref": "release/1"}, format="json"
    )
    invalid = authenticated_client.patch(
        f"/api/repositories/{source.pk}/", {"owner": "../invalid"}, format="json"
    )

    assert valid.status_code == 200
    assert invalid.status_code == 400
    source.refresh_from_db()
    assert source.owner == "example"
    assert source.ref == "release/1"


@pytest.mark.django_db
def test_existing_asset_kind_cannot_be_changed_via_api(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    Repository.objects.create(asset=asset, owner="example", repository_name="backend")

    response = authenticated_client.patch(
        f"/api/assets/{asset.pk}/", {"kind": Asset.Kind.CONTAINER_IMAGE}, format="json"
    )

    assert response.status_code == 400
    asset.refresh_from_db()
    assert asset.kind == Asset.Kind.REPOSITORY
    assert Repository.objects.filter(asset=asset).exists()


@pytest.mark.django_db
def test_container_api_rejects_unscannable_image_reference(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)

    response = authenticated_client.post(
        "/api/container-images/",
        {"asset": asset.pk, "image_reference": "--invalid"},
        format="json",
    )

    assert response.status_code == 400
    assert not ContainerImage.objects.exists()


@pytest.mark.django_db
def test_container_api_rejects_invalid_edits_without_changing_the_source(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    source = ContainerImage.objects.create(asset=asset, image_reference="example:local")

    response = authenticated_client.patch(
        f"/api/container-images/{source.pk}/",
        {"image_reference": "invalid image"},
        format="json",
    )

    assert response.status_code == 400
    source.refresh_from_db()
    assert source.image_reference == "example:local"


@pytest.mark.django_db
def test_container_api_clears_old_digest_only_when_reference_changes(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    resolved_at = timezone.now()
    source = ContainerImage.objects.create(
        asset=asset,
        image_reference="example:local",
        resolved_digest=f"sha256:{'a' * 64}",
        digest_resolved_at=resolved_at,
    )

    unchanged = authenticated_client.patch(
        f"/api/container-images/{source.pk}/",
        {"image_reference": "example:local"},
        format="json",
    )
    source.refresh_from_db()
    assert unchanged.status_code == 200
    assert source.resolved_digest == f"sha256:{'a' * 64}"
    assert source.digest_resolved_at == resolved_at

    changed = authenticated_client.patch(
        f"/api/container-images/{source.pk}/",
        {"image_reference": "example:other"},
        format="json",
    )
    source.refresh_from_db()
    assert changed.status_code == 200
    assert source.image_reference == "example:other"
    assert source.resolved_digest == ""
    assert source.digest_resolved_at is None


@pytest.mark.django_db
def test_container_api_clears_digest_when_source_moves_to_another_asset(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="image", kind=Asset.Kind.CONTAINER_IMAGE)
    other = Asset.objects.create(name="other", kind=Asset.Kind.CONTAINER_IMAGE)
    source = ContainerImage.objects.create(
        asset=asset,
        image_reference="example:local",
        resolved_digest=f"sha256:{'a' * 64}",
        digest_resolved_at=timezone.now(),
    )

    response = authenticated_client.patch(
        f"/api/container-images/{source.pk}/", {"asset": other.pk}, format="json"
    )

    source.refresh_from_db()
    assert response.status_code == 200
    assert source.asset_id == other.pk
    assert source.resolved_digest == ""
    assert source.digest_resolved_at is None


@pytest.mark.django_db
def test_authenticated_client_can_configure_container_image(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="nginx-production", kind=Asset.Kind.CONTAINER_IMAGE)

    response = authenticated_client.post(
        "/api/container-images/",
        {
            "asset": asset.pk,
            "image_reference": "nginx:1.27",
            "resolved_digest": f"sha256:{'a' * 64}",
            "digest_resolved_at": "2026-11-21T09:00:00Z",
        },
        format="json",
    )

    assert response.status_code == 201
    image = ContainerImage.objects.get(asset=asset)
    assert image.image_reference == "nginx:1.27"
    assert image.resolved_digest == ""
    assert image.digest_resolved_at is None


@pytest.mark.django_db
def test_asset_sbom_endpoint_returns_bounded_normalized_components(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(
        asset=asset,
        scanner_name="test-scanner",
        status=ScanRun.Status.SUCCEEDED,
    )
    sbom = json.loads(SBOM_FIXTURE.read_text(encoding="utf-8"))
    ingest_sbom(scan, SBOMDocument.Format.CYCLONEDX, sbom)

    response = authenticated_client.get(f"/api/assets/{asset.pk}/sbom/?limit=1")

    assert response.status_code == 200
    assert response.data["asset_id"] == asset.pk
    assert response.data["total"] == 2
    assert len(response.data["items"]) == 1
    assert "purl" not in response.data["items"][0]
    assert "path" not in response.data["items"][0]

    oversized_page = authenticated_client.get(f"/api/assets/{asset.pk}/sbom/?limit=101")

    assert oversized_page.status_code == 400


@pytest.mark.django_db
def test_asset_sbom_endpoint_rejects_a_scan_run_from_another_asset(
    authenticated_client: APIClient,
) -> None:
    asset = Asset.objects.create(name="backend", kind=Asset.Kind.REPOSITORY)
    other_asset = Asset.objects.create(name="frontend", kind=Asset.Kind.REPOSITORY)
    other_scan = ScanRun.objects.create(asset=other_asset, scanner_name="test-scanner")

    response = authenticated_client.get(f"/api/assets/{asset.pk}/sbom/?scan_run_id={other_scan.pk}")

    assert response.status_code == 400
