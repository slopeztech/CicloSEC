"""Portfolio hierarchy and explicit classification."""

import base64
import json
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import Barrier, Event
from urllib.request import Request, urlopen

import pytest
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import close_old_connections, connection, transaction
from django.test import Client
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset, Project, ProjectGroupGrant, ProjectTag, ProjectVersion
from ciclosec.assets.portfolio import (
    assign_asset_project,
    assign_scan_version,
    create_project_version,
    effective_project_permissions,
    remove_group_grant,
    save_project,
    set_group_grant,
)
from ciclosec.scans.models import ScanRun


@pytest.mark.django_db
def test_portfolio_ui_manages_project_access_and_scan_classification() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-ui-admin")
    reader = get_user_model().objects.create_user(username="portfolio-ui-reader")
    group = Group.objects.create(name="portfolio-ui-readers")
    reader.groups.add(group)
    asset = Asset.objects.create(name="portfolio-ui-asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    client = Client()
    client.force_login(admin)

    assert client.get("/portfolio/").status_code == 200
    response = client.post("/portfolio/", {
        "action": "create_project", "name": "UI project", "parent": "",
        "archived": "", "confirm": "on",
    })
    assert response.status_code == 302
    project = Project.objects.get(name="UI project")
    response = client.post("/portfolio/", {
        "action": "create_version", "project": project.pk, "name": "1.0", "confirm": "on",
    })
    assert response.status_code == 302
    version = ProjectVersion.objects.get(project=project)
    response = client.post("/portfolio/", {
        "action": "create_tag", "name": "production", "confirm": "on",
    })
    assert response.status_code == 302
    tag = ProjectTag.objects.get(name="production")
    response = client.post("/portfolio/", {
        "action": "set_tag", "project": project.pk, "tag": tag.pk,
        "present": "on", "confirm": "on",
    })
    assert response.status_code == 302
    response = client.post("/portfolio/", {
        "action": "save_grant", "project": project.pk, "group": group.pk,
        "can_read": "on", "can_operate": "", "can_export_sbom": "", "confirm": "on",
    })
    assert response.status_code == 302
    response = client.post("/portfolio/", {
        "action": "assign_asset", "asset": asset.pk, "project": project.pk, "confirm": "on",
    })
    assert response.status_code == 302
    response = client.post("/portfolio/", {
        "action": "assign_scan_version", "scan_id": scan.pk,
        "version": version.pk, "confirm": "on",
    })
    assert response.status_code == 302

    asset.refresh_from_db()
    scan.refresh_from_db()
    assert asset.project_id == project.pk
    assert scan.project_version_id == version.pk
    assert project.tags.filter(pk=tag.pk).exists()
    assert ProjectGroupGrant.objects.filter(
        project=project, group=group, can_read=True
    ).exists()
    assert LogEntry.objects.filter(user=admin, change_message__contains="(UI)").count() >= 5


@pytest.mark.django_db
def test_portfolio_ui_requires_active_superuser_and_confirmation() -> None:
    user = get_user_model().objects.create_user(username="portfolio-ui-user")
    client = Client()
    client.force_login(user)
    assert client.get("/portfolio/").status_code == 403
    admin = get_user_model().objects.create_superuser(username="portfolio-ui-admin")
    client.force_login(admin)
    response = client.post("/portfolio/", {
        "action": "create_project", "name": "Must not exist", "parent": "",
        "archived": "",
    })
    assert response.status_code == 302
    assert not Project.objects.filter(name="Must not exist").exists()


@pytest.mark.django_db
def test_project_hierarchy_rejects_cycles_and_duplicate_names() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    root = save_project(actor_id=admin.pk, name="Root", parent_id=None, archived=False)
    child = save_project(actor_id=admin.pk, name="Child", parent_id=root.pk, archived=False)
    with pytest.raises(ValidationError, match="cycles"):
        save_project(
            actor_id=admin.pk, project_id=root.pk, name="Root", parent_id=child.pk, archived=False
        )
    with pytest.raises(ValidationError):
        save_project(actor_id=admin.pk, name="root", parent_id=None, archived=False)
    root.refresh_from_db()
    assert root.parent_id is None
    assert Project.objects.count() == 2
    assert LogEntry.objects.filter(user=admin).count() == 2


@pytest.mark.django_db
def test_classification_is_explicit_and_never_crosses_projects() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    first = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    second = save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=first.pk, name="1.0")
    wrong_version = create_project_version(actor_id=admin.pk, project_id=second.pk, name="1.0")
    asset = Asset.objects.create(name="legacy", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    assert asset.project_id is None and scan.project_version_id is None
    assign_asset_project(actor_id=admin.pk, asset_id=asset.pk, project_id=first.pk)
    with pytest.raises(ValidationError, match="asset's project"):
        assign_scan_version(actor_id=admin.pk, scan_id=scan.pk, version_id=wrong_version.pk)
    scan.refresh_from_db()
    assert scan.project_version_id is None
    assign_scan_version(actor_id=admin.pk, scan_id=scan.pk, version_id=version.pk)
    with pytest.raises(ValidationError, match="scan history"):
        assign_asset_project(actor_id=admin.pk, asset_id=asset.pk, project_id=second.pk)
    scan.refresh_from_db()
    assert scan.project_version_id == version.pk


@pytest.mark.django_db
def test_portfolio_mutations_require_active_superuser() -> None:
    operator = get_user_model().objects.create_user(username="operator", is_staff=True)
    with pytest.raises(PermissionDenied):
        save_project(actor_id=operator.pk, name="Denied", parent_id=None, archived=False)
    assert not Project.objects.exists()
    assert not ProjectVersion.objects.exists()
    assert not LogEntry.objects.filter(user=operator).exists()


@pytest.mark.django_db
def test_group_grants_inherit_and_follow_reparenting_and_revocation() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    user = get_user_model().objects.create_user(username="reader")
    group = Group.objects.create(name="project-team")
    user.groups.add(group)
    root = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    child = save_project(actor_id=admin.pk, name="B", parent_id=root.pk, archived=False)
    other = save_project(actor_id=admin.pk, name="C", parent_id=None, archived=False)
    set_group_grant(
        actor_id=admin.pk, project_id=root.pk, group_id=group.pk,
        can_read=True, can_operate=False, can_export_sbom=True, can_export_vex=True,
    )
    assert effective_project_permissions(actor_id=user.pk, project_id=child.pk) == {
        "read", "export_sbom", "export_vex"
    }
    assert not effective_project_permissions(actor_id=user.pk, project_id=other.pk)
    assert not effective_project_permissions(actor_id=user.pk, project_id=None)
    assert effective_project_permissions(actor_id=admin.pk, project_id=None) == {
        "read", "operate", "export_sbom", "export_vex"
    }
    save_project(
        actor_id=admin.pk, project_id=child.pk, name="B", parent_id=other.pk, archived=False
    )
    assert not effective_project_permissions(actor_id=user.pk, project_id=child.pk)
    user.is_active = False
    user.save(update_fields=["is_active"])
    assert not effective_project_permissions(actor_id=user.pk, project_id=root.pk)
    user.is_active = True
    user.save(update_fields=["is_active"])
    user.groups.remove(group)
    assert not effective_project_permissions(actor_id=user.pk, project_id=root.pk)
    remove_group_grant(actor_id=admin.pk, project_id=root.pk, group_id=group.pk)
    assert not effective_project_permissions(actor_id=user.pk, project_id=root.pk)


@pytest.mark.django_db
def test_group_grants_combine_across_ancestors_and_groups() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    user = get_user_model().objects.create_user(username="operator", is_staff=True)
    readers = Group.objects.create(name="readers")
    operators = Group.objects.create(name="operators")
    user.groups.add(readers, operators)
    root = save_project(actor_id=admin.pk, name="Root", parent_id=None, archived=False)
    child = save_project(actor_id=admin.pk, name="Child", parent_id=root.pk, archived=False)
    set_group_grant(
        actor_id=admin.pk, project_id=root.pk, group_id=readers.pk,
        can_read=True, can_operate=False, can_export_sbom=False,
    )
    set_group_grant(
        actor_id=admin.pk, project_id=child.pk, group_id=operators.pk,
        can_read=False, can_operate=True, can_export_sbom=False,
    )
    assert effective_project_permissions(actor_id=user.pk, project_id=child.pk) == {
        "read", "operate"
    }
    assert effective_project_permissions(actor_id=user.pk, project_id=root.pk) == {"read"}


@pytest.mark.django_db
def test_group_grant_api_requires_admin_and_confirmation() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    user = get_user_model().objects.create_user(username="reader")
    group = Group.objects.create(name="project-team")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    client = APIClient()
    url = f"/api/admin/projects/{project.pk}/groups/{group.pk}/"
    values = {
        "can_read": True,
        "can_operate": False,
        "can_export_sbom": False,
        "can_export_vex": True,
    }
    client.force_authenticate(user)
    assert client.put(url, {**values, "confirm": True}, format="json").status_code == 403
    client.force_authenticate(admin)
    assert client.put(url, values, format="json").status_code == 400
    assert client.put(url, {**values, "confirm": "true"}, format="json").status_code == 400
    assert client.put(url, {**values, "confirm": True}, format="json").status_code == 200
    page = client.get(f"/api/admin/projects/{project.pk}/groups/?limit=1")
    assert page.status_code == 200
    assert page.data["total"] == 1
    assert page.data["items"][0]["group_id"] == group.pk
    assert page.data["items"][0]["can_export_vex"] is True
    assert client.delete(url, {}, format="json").status_code == 400
    assert client.delete(url, {"confirm": True}, format="json").status_code == 204
    assert client.delete(url, {"confirm": True}, format="json").status_code == 404
    entries = LogEntry.objects.filter(content_type__model="projectgroupgrant").order_by("pk")
    assert entries.count() == 2
    assert all(
        f"Project #{project.pk}, group #{group.pk}" == entry.object_repr for entry in entries
    )


@pytest.mark.django_db
def test_version_and_tag_administration_preserves_history() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    reader = get_user_model().objects.create_user(username="reader")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    version = create_project_version(actor_id=admin.pk, project_id=project.pk, name="1.0")
    client = APIClient()
    client.force_authenticate(admin)
    version_url = f"/api/admin/projects/{project.pk}/versions/{version.pk}/"
    assert client.put(
        version_url, {"name": "1.1", "archived": True, "confirm": True}, format="json"
    ).status_code == 200
    version.refresh_from_db()
    assert (version.name, version.archived) == ("1.1", True)
    asset = Asset.objects.create(name="project-asset", kind=Asset.Kind.REPOSITORY, project=project)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    assert client.post(
        f"/api/admin/scans/{scan.pk}/version/",
        {"version_id": version.pk, "confirm": True},
        format="json",
    ).status_code == 400
    other = save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    assert client.put(
        f"/api/admin/projects/{other.pk}/versions/{version.pk}/",
        {"name": "1.1", "archived": False, "confirm": True},
        format="json",
    ).status_code == 404
    assert client.put(
        version_url, {"name": "1.1", "archived": False}, format="json"
    ).status_code == 400
    tag = client.post(
        "/api/admin/project-tags/", {"name": "production", "confirm": True}, format="json"
    )
    assert tag.status_code == 201
    tag_id = tag.data["id"]
    assert client.post(
        "/api/admin/project-tags/", {"name": "PRODUCTION", "confirm": True}, format="json"
    ).status_code == 400
    association = f"/api/admin/projects/{project.pk}/tags/{tag_id}/"
    assert client.put(association, {"confirm": True}, format="json").status_code == 200
    assert client.get(f"/api/admin/projects/{project.pk}/tags/").data["total"] == 1
    assert client.delete(
        f"/api/admin/project-tags/{tag_id}/", {"confirm": True}, format="json"
    ).status_code == 400
    client.force_authenticate(reader)
    assert client.get("/api/admin/project-tags/").status_code == 403
    client.force_authenticate(admin)
    assert client.delete(association, {"confirm": True}, format="json").status_code == 204
    assert client.delete(
        f"/api/admin/project-tags/{tag_id}/", {"confirm": True}, format="json"
    ).status_code == 204


@pytest.mark.django_db
def test_admin_portfolio_api_requires_confirmation_and_explicit_classification() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    reader = get_user_model().objects.create_user(username="portfolio-reader")
    asset = Asset.objects.create(name="legacy", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    client = APIClient()
    client.force_authenticate(reader)
    assert client.get("/api/admin/projects/").status_code == 403
    client.force_authenticate(admin)
    assert client.get(f"/api/admin/assets/{asset.pk}/project/").data["project_id"] is None
    assert client.get(f"/api/admin/scans/{scan.pk}/version/").data["project_version_id"] is None
    assert client.post("/api/admin/projects/", {"name": "A"}, format="json").status_code == 400
    assert client.post(
        "/api/admin/projects/", {"name": "A", "confirm": "true"}, format="json"
    ).status_code == 400
    created = client.post(
        "/api/admin/projects/", {"name": "A", "confirm": True}, format="json"
    )
    assert created.status_code == 201
    project_id = created.data["id"]
    created_version = client.post(
        f"/api/admin/projects/{project_id}/versions/",
        {"name": "1.0", "project_id": project_id, "confirm": True}, format="json",
    )
    assert created_version.status_code == 201
    version_id = created_version.data["id"]
    assert client.post(
        f"/api/admin/scans/{scan.pk}/version/",
        {"version_id": version_id, "confirm": True}, format="json",
    ).status_code == 400
    assert client.post(
        f"/api/admin/assets/{asset.pk}/project/",
        {"project_id": project_id, "confirm": True}, format="json",
    ).status_code == 200
    assert client.post(
        f"/api/admin/scans/{scan.pk}/version/",
        {"version_id": version_id, "confirm": True}, format="json",
    ).status_code == 200
    assert client.get(f"/api/admin/assets/{asset.pk}/project/").data["project_id"] == project_id
    assert (
        client.get(f"/api/admin/scans/{scan.pk}/version/").data["project_version_id"] == version_id
    )
    assert client.put(
        f"/api/admin/projects/{project_id}/",
        {"name": "A", "parent_id": project_id, "confirm": True}, format="json",
    ).status_code == 400


@pytest.mark.django_db
def test_portfolio_api_pages_and_invalid_resources() -> None:
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    create_project_version(actor_id=admin.pk, project_id=project.pk, name="1")
    create_project_version(actor_id=admin.pk, project_id=project.pk, name="2")
    client = APIClient()
    client.force_authenticate(admin)
    projects = client.get("/api/admin/projects/?limit=1&offset=1")
    assert projects.status_code == 200
    assert projects.data["total"] == 2
    assert [item["name"] for item in projects.data["items"]] == ["B"]
    versions = client.get(f"/api/admin/projects/{project.pk}/versions/?limit=1&offset=1")
    assert versions.status_code == 200
    assert versions.data["total"] == 2
    assert [item["name"] for item in versions.data["items"]] == ["2"]
    assert client.get("/api/admin/projects/?limit=101").status_code == 400
    assert client.get("/api/admin/projects/999999/versions/").status_code == 404
    assert client.put(
        "/api/admin/projects/999999/",
        {"name": "Missing", "confirm": True},
        format="json",
    ).status_code == 404
    assert client.post(
        "/api/admin/projects/", {"name": "a", "confirm": True}, format="json"
    ).status_code == 400
    assert client.post(
        f"/api/admin/projects/{project.pk}/versions/",
        {"project_id": project.pk, "name": "1", "confirm": True},
        format="json",
    ).status_code == 400
    assert client.post(
        "/api/admin/assets/999999/project/",
        {"project_id": project.pk, "confirm": True},
        format="json",
    ).status_code == 404
    asset = Asset.objects.create(name="missing-version", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    assert client.post(
        f"/api/admin/scans/{scan.pk}/version/",
        {"version_id": 999999, "confirm": True},
        format="json",
    ).status_code == 404


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_portfolio_api_over_http(live_server: object) -> None:
    get_user_model().objects.create_superuser(username="portfolio-admin", password="test-only")
    group = Group.objects.create(name="http-team")
    asset = Asset.objects.create(name="http-asset", kind=Asset.Kind.REPOSITORY)
    scan = ScanRun.objects.create(asset=asset, scanner_name="test")
    token = base64.b64encode(b"portfolio-admin:test-only").decode("ascii")

    def request(method: str, path: str, data: dict[str, object] | None = None) -> dict:
        body = json.dumps(data).encode() if data is not None else None
        http_request = Request(
            f"{live_server.url}{path}",
            data=body,
            method=method,
            headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
        )
        with urlopen(http_request, timeout=10) as response:
            assert 200 <= response.status < 300
            if response.status == 204:
                return {}
            return json.load(response)

    project = request("POST", "/api/admin/projects/", {"name": "HTTP", "confirm": True})
    project_id = project["id"]
    request("GET", "/api/admin/projects/")
    request("GET", f"/api/admin/projects/{project_id}/")
    request("PUT", f"/api/admin/projects/{project_id}/", {"name": "HTTP", "confirm": True})
    version = request(
        "POST", f"/api/admin/projects/{project_id}/versions/",
        {"project_id": project_id, "name": "1", "confirm": True},
    )
    request("GET", f"/api/admin/projects/{project_id}/versions/")
    version_url = f"/api/admin/projects/{project_id}/versions/{version['id']}/"
    request("GET", version_url)
    request("PUT", version_url, {"name": "1.1", "archived": False, "confirm": True})
    tag = request("POST", "/api/admin/project-tags/", {"name": "HTTP", "confirm": True})
    tag_url = f"/api/admin/project-tags/{tag['id']}/"
    assignment_url = f"/api/admin/projects/{project_id}/tags/{tag['id']}/"
    request("GET", "/api/admin/project-tags/")
    request("PUT", tag_url, {"name": "HTTP tag", "confirm": True})
    request("PUT", assignment_url, {"confirm": True})
    request("GET", f"/api/admin/projects/{project_id}/tags/")
    request("DELETE", assignment_url, {"confirm": True})
    request("DELETE", tag_url, {"confirm": True})
    group_url = f"/api/admin/projects/{project_id}/groups/{group.pk}/"
    request(
        "PUT", group_url,
        {"can_read": True, "can_operate": False, "can_export_sbom": False, "confirm": True},
    )
    request("GET", f"/api/admin/projects/{project_id}/groups/")
    request("DELETE", group_url, {"confirm": True})
    request(
        "POST", f"/api/admin/assets/{asset.pk}/project/",
        {"project_id": project_id, "confirm": True},
    )
    request("GET", f"/api/admin/assets/{asset.pk}/project/")
    result = request(
        "POST", f"/api/admin/scans/{scan.pk}/version/",
        {"version_id": version["id"], "confirm": True},
    )
    assert result["project_version_id"] == version["id"]
    request("GET", f"/api/admin/scans/{scan.pk}/version/")


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_concurrent_hierarchy_changes_cannot_create_cycle() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent hierarchy changes require PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    first = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    second = save_project(actor_id=admin.pk, name="B", parent_id=None, archived=False)
    barrier = Barrier(2)

    def update(project_id: int, parent_id: int, name: str) -> bool:
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            try:
                save_project(
                    actor_id=admin.pk, project_id=project_id, name=name,
                    parent_id=parent_id, archived=False,
                )
                return True
            except ValidationError:
                return False
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        result1 = pool.submit(update, first.pk, second.pk, "A")
        result2 = pool.submit(update, second.pk, first.pk, "B")
        assert sorted([result1.result(timeout=30), result2.result(timeout=30)]) == [False, True]


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("configuration_state")
def test_group_revocation_waits_for_inflight_authorization_transaction() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Concurrent authorization requires PostgreSQL")
    admin = get_user_model().objects.create_superuser(username="portfolio-admin")
    user = get_user_model().objects.create_user(username="reader")
    group = Group.objects.create(name="project-team")
    user.groups.add(group)
    project = save_project(actor_id=admin.pk, name="A", parent_id=None, archived=False)
    set_group_grant(
        actor_id=admin.pk, project_id=project.pk, group_id=group.pk,
        can_read=True, can_operate=False, can_export_sbom=False,
    )
    with pytest.raises(transaction.TransactionManagementError, match="transaction"):
        effective_project_permissions(actor_id=user.pk, project_id=project.pk)
    authorized = Event()
    release = Event()
    revoking = Event()

    def authorized_operation() -> None:
        close_old_connections()
        try:
            with transaction.atomic():
                assert "read" in effective_project_permissions(
                    actor_id=user.pk, project_id=project.pk
                )
                authorized.set()
                assert release.wait(timeout=10)
        finally:
            close_old_connections()

    def revoke() -> None:
        close_old_connections()
        try:
            revoking.set()
            remove_group_grant(actor_id=admin.pk, project_id=project.pk, group_id=group.pk)
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        operation = pool.submit(authorized_operation)
        assert authorized.wait(timeout=10)
        revocation = pool.submit(revoke)
        assert revoking.wait(timeout=10)
        with pytest.raises(TimeoutError):
            revocation.result(timeout=0.25)
        release.set()
        operation.result(timeout=30)
        revocation.result(timeout=30)
    with transaction.atomic():
        assert not effective_project_permissions(actor_id=user.pk, project_id=project.pk)
