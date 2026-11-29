"""Account administration confirmation, audit and last-administrator safety."""

import io
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

import pytest
from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.db import close_old_connections, connection, transaction
from django.test import Client
from django.utils import timezone
from rest_framework.test import APIClient

from ciclosec.assets.models import Asset
from ciclosec.common.models import ConfigurationState
from ciclosec.project.admin import AccountAdmin, ManagedGroupAdmin
from ciclosec.scans.models import ScanRun

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


@pytest.mark.parametrize(
    ("is_staff", "is_superuser", "is_active", "allowed"),
    [
        (False, True, True, True),
        (True, True, True, True),
        (True, False, True, False),
        (False, False, True, False),
        (True, True, False, False),
    ],
)
def test_admin_login_requires_active_superuser_not_staff(
    is_staff: bool, is_superuser: bool, is_active: bool, allowed: bool
) -> None:
    get_user_model().objects.create_user(
        username="login-user",
        password="test-password",
        is_staff=is_staff,
        is_superuser=is_superuser,
        is_active=is_active,
    )
    client = Client(enforce_csrf_checks=True)
    assert client.get("/admin/login/").status_code == 200
    response = client.post(
        "/admin/login/",
        {"username": "login-user", "password": "test-password"},
        HTTP_X_CSRFTOKEN=client.cookies["csrftoken"].value,
    )
    assert response.status_code == (302 if allowed else 200)
    assert client.get("/admin/").status_code == (200 if allowed else 302)


def test_asset_audit_admin_shows_other_actors_and_only_redacted_events(client: Client) -> None:
    operator = get_user_model().objects.create_user(username="audit-operator", is_staff=True)
    administrator = get_user_model().objects.create_user(
        username="audit-admin", password="test-password", is_staff=False, is_superuser=True
    )
    api = APIClient()
    api.force_authenticate(operator)
    asset = api.post(
        "/api/assets/", {"name": "private-asset-name", "kind": "repository"}, format="json"
    )
    assert asset.status_code == 201
    repository = api.post(
        "/api/repositories/",
        {
            "asset": asset.data["id"],
            "owner": "private-owner",
            "repository_name": "repo",
            "credential_env": "CICLOSEC_GITHUB_TOKEN",
        },
        format="json",
    )
    assert repository.status_code == 201
    assert (
        api.patch(
            f"/api/repositories/{repository.data['id']}/", {"ref": "private-branch"}, format="json"
        ).status_code
        == 200
    )
    image_asset = api.post(
        "/api/assets/", {"name": "private-image-asset", "kind": "container_image"}, format="json"
    )
    assert image_asset.status_code == 201
    image = api.post(
        "/api/container-images/",
        {"asset": image_asset.data["id"], "image_reference": "private-image:local"},
        format="json",
    )
    assert image.status_code == 201
    api.force_authenticate(administrator)
    assert (
        api.delete(
            f"/api/repositories/{repository.data['id']}/", {"confirm": True}, format="json"
        ).status_code
        == 204
    )
    client.force_login(operator)
    assert (
        client.post(
            "/assets/new/?kind=repository",
            {
                "name": "private-dashboard-asset",
                "environment": "local",
                "exposure": "internal",
                "enabled": "on",
                "owner": "private-dashboard-owner",
                "repository_name": "repo",
                "ref": "main",
            },
        ).status_code
        == 302
    )
    unexpected = LogEntry.objects.create(
        user=operator,
        content_type=ContentType.objects.get_for_model(Asset),
        object_id="123",
        object_repr="private-legacy-object",
        action_flag=CHANGE,
        change_message="private-legacy-message",
    )
    unrelated = LogEntry.objects.create(
        user=administrator,
        content_type=ContentType.objects.get_for_model(operator),
        object_id=str(operator.pk),
        object_repr="private-account",
        action_flag=ADDITION,
        change_message="Created via API",
    )
    redacted = LogEntry.objects.create(
        user=operator,
        content_type=ContentType.objects.get_for_model(Asset),
        object_id="235",
        object_repr="private-hidden-object",
        action_flag=ADDITION,
        change_message="Created via API",
    )
    contradictory = LogEntry.objects.create(
        user=operator,
        content_type=ContentType.objects.get_for_model(Asset),
        object_id="236",
        object_repr="private-invalid-action",
        action_flag=ADDITION,
        change_message="Saved via API",
    )
    client.force_login(administrator)
    index = client.get("/admin/")
    assert index.status_code == 200
    assert "Auditoría de activos y escaneos" in index.content.decode()
    assert "/admin/admin/logentry/" in index.content.decode()
    response = client.get("/admin/admin/logentry/")
    assert response.status_code == 200
    assert "no-store" in response["Cache-Control"]
    assert "private" in response["Cache-Control"]
    assert "Auditoría de activos y escaneos" in response.content.decode()
    events = list(response.context["cl"].result_list)
    assert len(events) == 9
    assert {event.user_id for event in events} == {operator.pk, administrator.pk}
    assert {event.action_flag for event in events} == {ADDITION, CHANGE, DELETION}
    assert {event.content_type.model for event in events} == {
        "asset",
        "repository",
        "containerimage",
    }
    assert unexpected not in events and unrelated not in events and contradictory not in events
    assert redacted in events
    html = response.content.decode()
    assert "audit-operator" in html and "audit-admin" in html
    assert "dashboard" in html and "API" in html
    assert "private" not in html and "CICLOSEC_GITHUB_TOKEN" not in html
    filtered = client.get("/admin/admin/logentry/?action_flag__exact=3")
    assert filtered.status_code == 200
    assert len(filtered.context["cl"].result_list) == 1
    search = client.get("/admin/admin/logentry/", {"q": "audit-operator"})
    assert search.status_code == 200
    assert {event.user_id for event in search.context["cl"].result_list} == {operator.pk}
    for event in (unexpected, unrelated, redacted, contradictory):
        response = client.get(f"/admin/admin/logentry/{event.pk}/change/")
        assert response.status_code in {302, 403, 404}
        assert "private" not in response.content.decode()


@pytest.mark.parametrize("role", ["anonymous", "reader", "operator", "inactive"])
def test_asset_audit_admin_denies_non_superusers_even_with_permissions(
    client: Client, role: str
) -> None:
    if role != "anonymous":
        user = get_user_model().objects.create_user(
            username=role, is_staff=role == "operator", is_active=role != "inactive"
        )
        permissions = list(
            Permission.objects.filter(
                content_type__app_label="admin", codename__endswith="logentry"
            )
        )
        assert permissions
        user.user_permissions.add(*permissions)
        client.force_login(user)
    assert client.get("/admin/admin/logentry/").status_code in {302, 403}


def test_asset_audit_admin_rechecks_superuser_after_session_revocation(client: Client) -> None:
    administrator = get_user_model().objects.create_superuser(
        username="audit-admin", password="test-password"
    )
    client.force_login(administrator)
    assert client.get("/admin/admin/logentry/").status_code == 200
    get_user_model().objects.filter(pk=administrator.pk).update(is_superuser=False)
    assert client.get("/admin/admin/logentry/").status_code in {302, 403}


def test_audit_admin_displays_scan_cancellations_without_scan_details(client: Client) -> None:
    operator = get_user_model().objects.create_user(username="scan-operator", is_staff=True)
    admin = get_user_model().objects.create_superuser(username="admin", password="test-password")
    asset = Asset.objects.create(name="private-asset", kind=Asset.Kind.REPOSITORY)
    first = ScanRun.objects.create(asset=asset, scanner_name="private-scanner")
    second = ScanRun.objects.create(asset=asset, scanner_name="private-scanner")
    api = APIClient()
    api.force_authenticate(operator)
    assert (
        api.post(
            f"/api/scans/{first.pk}/cancel-queued/", {"confirm": True}, format="json"
        ).status_code
        == 200
    )
    client.force_login(operator)
    assert client.post(f"/history/{second.pk}/cancel/", {"confirm": "true"}).status_code == 302
    excluded = LogEntry.objects.create(
        user=operator,
        content_type=ContentType.objects.get_for_model(ScanRun),
        object_id="99",
        object_repr="private-scan",
        action_flag=CHANGE,
        change_message="private-unrecognized-scan-event",
    )
    client.force_login(admin)
    index = client.get("/admin/")
    assert "Auditoría de activos y escaneos" in index.content.decode()
    response = client.get("/admin/admin/logentry/")
    assert response.status_code == 200
    events = list(response.context["cl"].result_list)
    assert len(events) == 2 and excluded not in events
    assert {event.object_id for event in events} == {str(first.pk), str(second.pk)}
    html = response.content.decode()
    assert "Cancelación en cola" in html
    assert "scan-operator" in html
    assert "API" in html and "dashboard" in html
    assert "private" not in html
    for event in events:
        assert client.get(f"/admin/admin/logentry/{event.pk}/change/").status_code == 403


def test_asset_audit_admin_disallows_all_writes(client: Client) -> None:
    administrator = get_user_model().objects.create_superuser(
        username="audit-admin", password="test-password"
    )
    api = APIClient()
    api.force_authenticate(administrator)
    assert (
        api.post(
            "/api/assets/", {"name": "private-asset", "kind": "repository"}, format="json"
        ).status_code
        == 201
    )
    event = LogEntry.objects.get()
    client.force_login(administrator)
    detail = client.get(f"/admin/admin/logentry/{event.pk}/change/")
    assert detail.status_code == 403
    assert "private-asset" not in detail.content.decode()
    assert client.get(f"/admin/admin/logentry/{event.pk}/history/").status_code == 403
    assert (
        client.post(f"/admin/admin/logentry/{event.pk}/change/", {"object_id": "999"}).status_code
        == 403
    )
    assert (
        client.post(f"/admin/admin/logentry/{event.pk}/delete/", {"post": "yes"}).status_code == 403
    )
    assert client.post("/admin/admin/logentry/add/", {}).status_code == 403
    client.post(
        "/admin/admin/logentry/",
        {"action": "delete_selected", "_selected_action": str(event.pk), "post": "yes"},
    )
    event.refresh_from_db()
    assert event.object_id != "999"


def account_data(user, *, active=True, staff=True, superuser=True, confirm=True):
    joined = timezone.localtime(user.date_joined)
    return {
        "username": user.username,
        "is_active": "on" if active else "",
        "is_staff": "on" if staff else "",
        "is_superuser": "on" if superuser else "",
        "date_joined_0": joined.strftime("%Y-%m-%d"),
        "date_joined_1": joined.strftime("%H:%M:%S"),
        "confirm": "on" if confirm else "",
        "_save": "Save",
    }


@pytest.mark.parametrize("removed", ["active", "superuser"])
def test_last_active_superuser_cannot_be_disabled_or_demoted(client: Client, removed: str) -> None:
    user = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client.force_login(user)
    response = client.post(
        f"/admin/auth/user/{user.pk}/change/",
        account_data(user, active=removed != "active", superuser=removed != "superuser"),
    )
    assert response.status_code == 200
    assert "último superadministrador activo" in response.content.decode()
    user.refresh_from_db()
    assert user.is_active and user.is_superuser
    assert not LogEntry.objects.exists()


def test_admin_account_changes_require_confirmation_and_are_audited(client: Client) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    target = get_user_model().objects.create_user(username="target")
    client.force_login(actor)
    path = f"/admin/auth/user/{target.pk}/change/"
    response = client.post(path, account_data(target, superuser=True, confirm=False))
    assert response.status_code == 200
    assert "confirm" in response.context["adminform"].form.errors
    target.refresh_from_db()
    assert not target.is_superuser and not LogEntry.objects.exists()
    response = client.post(path, account_data(target, superuser=True))
    assert response.status_code == 302
    target.refresh_from_db()
    assert target.is_staff and target.is_superuser
    entry = LogEntry.objects.get(action_flag=CHANGE)
    assert entry.user_id == actor.pk and entry.object_id == str(target.pk)
    assert "password" not in entry.change_message.lower()


def test_admin_account_creation_requires_confirmation(client: Client) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client.force_login(actor)
    data = {
        "username": "new-reader",
        "usable_password": "true",
        "password1": "synthetic-password-431",
        "password2": "synthetic-password-431",
        "_save": "Save",
    }
    response = client.post("/admin/auth/user/add/", data)
    assert response.status_code == 200
    assert "confirm" in response.context["adminform"].form.errors
    assert not get_user_model().objects.filter(username="new-reader").exists()
    data["confirm"] = "on"
    assert client.post("/admin/auth/user/add/", data).status_code == 302
    created = get_user_model().objects.get(username="new-reader")
    assert not created.is_staff and not created.is_superuser
    entry = LogEntry.objects.get(action_flag=ADDITION)
    assert "synthetic-password-431" not in entry.change_message
    assert "synthetic-password-431" not in entry.object_repr


def test_admin_password_change_requires_confirmation_and_audits_without_password(
    client: Client,
) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    target = get_user_model().objects.create_user(username="target", password="old-password")
    client.force_login(actor)
    path = f"/admin/auth/user/{target.pk}/password/"
    assert b'name="confirm"' in client.get(path).content
    data = {
        "usable_password": "true",
        "password1": "synthetic-new-password-431",
        "password2": "synthetic-new-password-431",
        "set-password": "Change password",
    }
    response = client.post(path, data)
    assert response.status_code == 200
    assert "confirm" in response.context["form"].errors
    target.refresh_from_db()
    assert target.check_password("old-password") and not LogEntry.objects.exists()
    data["confirm"] = "on"
    assert client.post(path, data).status_code == 302
    target.refresh_from_db()
    assert target.check_password("synthetic-new-password-431")
    event = LogEntry.objects.get(action_flag=CHANGE)
    assert "synthetic-new-password-431" not in json.dumps(
        {"message": event.change_message, "object": event.object_repr}
    )


def test_last_usable_admin_cannot_lose_password_or_privileges(client: Client) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    other = get_user_model().objects.create_superuser(username="other", password=None)
    assert not other.has_usable_password()
    client.force_login(actor)
    response = client.post(
        f"/admin/auth/user/{actor.pk}/password/",
        {"usable_password": "false", "unset-password": "Disable", "confirm": "on"},
    )
    assert response.status_code == 200
    assert "contraseña utilizable" in response.content.decode()
    response = client.post(
        f"/admin/auth/user/{actor.pk}/change/", account_data(actor, superuser=False)
    )
    assert response.status_code == 200
    assert "contraseña utilizable" in response.content.decode()
    actor.refresh_from_db()
    assert actor.is_superuser and actor.has_usable_password()
    assert not LogEntry.objects.exists()


def test_account_changes_roll_back_when_audit_fails(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    target = get_user_model().objects.create_user(username="target")
    client.force_login(actor)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AccountAdmin, "log_change", fail_audit)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        client.post(f"/admin/auth/user/{target.pk}/change/", account_data(target))
    target.refresh_from_db()
    assert not target.is_staff and not target.is_superuser


def test_deactivated_account_session_is_rejected(client: Client) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    target = get_user_model().objects.create_user(username="target", is_staff=True)
    target_client = Client()
    target_client.force_login(target)
    assert target_client.get("/").status_code == 200
    client.force_login(actor)
    assert (
        client.post(
            f"/admin/auth/user/{target.pk}/change/",
            account_data(target, active=False, superuser=False),
        ).status_code
        == 302
    )
    assert target_client.get("/").status_code == 302


def test_account_writes_require_csrf() -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    target = get_user_model().objects.create_user(username="target")
    client = Client(enforce_csrf_checks=True)
    client.force_login(actor)
    assert (
        client.post(f"/admin/auth/user/{target.pk}/change/", account_data(target)).status_code
        == 403
    )
    assert (
        client.post(f"/admin/auth/user/{target.pk}/password/", {"confirm": "on"}).status_code == 403
    )
    page = client.get(f"/admin/auth/user/{target.pk}/change/")
    data = account_data(target, superuser=False)
    data["csrfmiddlewaretoken"] = page.cookies["csrftoken"].value
    assert client.post(f"/admin/auth/user/{target.pk}/change/", data).status_code == 302
    target.refresh_from_db()
    assert target.is_staff and not target.is_superuser


def test_account_write_fails_closed_when_gate_is_missing(client: Client) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    target = get_user_model().objects.create_user(username="target")
    client.force_login(actor)
    ConfigurationState.objects.filter(pk=1).delete()
    with pytest.raises(ConfigurationState.DoesNotExist):
        client.post(f"/admin/auth/user/{target.pk}/change/", account_data(target))
    target.refresh_from_db()
    assert not target.is_superuser and not LogEntry.objects.exists()


def test_group_creation_and_edits_require_confirmation_and_audit_permissions(
    client: Client,
) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client.force_login(actor)
    permission = Permission.objects.get(codename="change_user")
    data = {"name": "private-group", "permissions": [permission.pk], "_save": "Save"}
    response = client.post("/admin/auth/group/add/", data)
    assert response.status_code == 200
    assert "confirm" in response.context["adminform"].form.errors
    assert not Group.objects.exists()
    data["confirm"] = "on"
    assert client.post("/admin/auth/group/add/", data).status_code == 302
    group = Group.objects.get(name="private-group")
    assert list(group.permissions.values_list("pk", flat=True)) == [permission.pk]
    addition = LogEntry.objects.get(action_flag=ADDITION)
    assert addition.object_repr == f"auth.Group #{group.pk}"
    assert str(permission.pk) in addition.change_message
    assert "private-group" not in addition.change_message
    path = f"/admin/auth/group/{group.pk}/change/"
    response = client.post(path, {"name": "renamed", "_save": "Save"})
    assert response.status_code == 200
    group.refresh_from_db()
    assert group.name == "private-group" and group.permissions.exists()
    assert (
        client.post(path, {"name": "renamed", "confirm": "on", "_save": "Save"}).status_code == 302
    )
    group.refresh_from_db()
    assert group.name == "renamed" and not group.permissions.exists()
    event = LogEntry.objects.get(action_flag=CHANGE)
    assert event.user_id == actor.pk
    assert str(permission.pk) in event.change_message
    assert "private-group" not in event.change_message and "renamed" not in event.change_message


@pytest.mark.parametrize("bulk", [False, True])
def test_group_deletion_requires_confirmation_and_audits_memberships(
    client: Client, bulk: bool
) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    member = get_user_model().objects.create_user(username="member", is_staff=True)
    group = Group.objects.create(name="private-group")
    permission = Permission.objects.get(codename="change_user")
    group.permissions.add(permission)
    member.groups.add(group)
    client.force_login(actor)
    path = "/admin/auth/group/" if bulk else f"/admin/auth/group/{group.pk}/delete/"
    data = {"action": "delete_selected", "_selected_action": str(group.pk)} if bulk else {}
    preview = client.post(path, data) if bulk else client.get(path)
    assert preview.status_code == 200
    assert Group.objects.filter(pk=group.pk).exists()
    assert client.post(path, {**data, "post": "no"}).status_code == 400
    assert Group.objects.filter(pk=group.pk).exists()
    assert client.post(path, {**data, "post": "yes"}).status_code == 302
    assert not Group.objects.filter(pk=group.pk).exists()
    assert not member.groups.exists()
    member.refresh_from_db()
    assert member.is_active and member.is_staff
    event = LogEntry.objects.get(action_flag=DELETION)
    assert event.user_id == actor.pk and event.object_id == str(group.pk)
    assert "Member count: 1" in event.change_message
    assert str(permission.pk) in event.change_message
    assert "private-group" not in event.object_repr + event.change_message


def test_group_changes_roll_back_when_audit_fails(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    group = Group.objects.create(name="original")
    permission = Permission.objects.get(codename="change_user")
    group.permissions.add(permission)
    client.force_login(actor)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(ManagedGroupAdmin, "_log_group", fail_audit)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        client.post(
            f"/admin/auth/group/{group.pk}/change/",
            {"name": "changed", "confirm": "on", "_save": "Save"},
        )
    group.refresh_from_db()
    assert group.name == "original" and group.permissions.filter(pk=permission.pk).exists()
    with pytest.raises(RuntimeError, match="audit unavailable"):
        client.post(f"/admin/auth/group/{group.pk}/delete/", {"post": "yes"})
    assert Group.objects.filter(pk=group.pk).exists()


def test_group_writes_require_csrf_and_active_superuser() -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    operator = get_user_model().objects.create_user(username="operator", is_staff=True)
    operator.user_permissions.add(Permission.objects.get(codename="change_group"))
    group = Group.objects.create(name="original")
    client = Client(enforce_csrf_checks=True)
    client.force_login(operator)
    assert client.get("/admin/auth/group/").status_code == 302
    client.force_login(actor)
    assert (
        client.post(
            f"/admin/auth/group/{group.pk}/change/",
            {"name": "changed", "confirm": "on", "_save": "Save"},
        ).status_code
        == 403
    )
    assert client.post(f"/admin/auth/group/{group.pk}/delete/", {"post": "yes"}).status_code == 403
    assert Group.objects.filter(pk=group.pk, name="original").exists()


def test_bulk_group_deletion_rolls_back_all_when_audit_fails(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    first, second = Group.objects.create(name="first"), Group.objects.create(name="second")
    client.force_login(actor)
    original = ManagedGroupAdmin._log_group
    calls = 0

    def fail_second(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("audit unavailable")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ManagedGroupAdmin, "_log_group", fail_second)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        client.post(
            "/admin/auth/group/",
            {
                "action": "delete_selected",
                "_selected_action": [first.pk, second.pk],
                "post": "yes",
            },
        )
    assert Group.objects.filter(pk__in=[first.pk, second.pk]).count() == 2
    assert not LogEntry.objects.exists()


def test_offline_superuser_recovery_uses_interactive_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    password = "synthetic-recovery-password-582"
    monkeypatch.setattr("getpass.getpass", lambda *args: password)
    output = io.StringIO()
    call_command(
        "createsuperuser",
        username="recovery",
        email="recovery@example.invalid",
        interactive=True,
        stdin=Terminal(),
        stdout=output,
    )
    user = get_user_model().objects.get(username="recovery")
    assert user.is_active and user.is_staff and user.is_superuser
    assert user.check_password(password)
    assert Client().login(username="recovery", password=password)
    assert password not in output.getvalue()
    assert not LogEntry.objects.exists()


def test_offline_superuser_recovery_warns_when_no_terminal() -> None:
    output = io.StringIO()
    call_command(
        "createsuperuser",
        username="recovery",
        email="recovery@example.invalid",
        interactive=True,
        stdin=io.StringIO(),
        stdout=output,
    )
    assert not get_user_model().objects.filter(username="recovery").exists()
    assert "skipped" in output.getvalue().lower()


@pytest.mark.django_db(transaction=True)
def test_group_write_rechecks_actor_after_concurrent_revocation() -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Group administration requires PostgreSQL row locking")
    actor = get_user_model().objects.create_superuser(username="admin", password="test-password")
    client = Client()
    client.force_login(actor)
    locked, attempted, release = Event(), Event(), Event()

    def revoke():
        close_old_connections()
        try:
            with transaction.atomic():
                ConfigurationState.objects.select_for_update().get(pk=1)
                get_user_model().objects.filter(pk=actor.pk).update(is_superuser=False)
                locked.set()
                if not release.wait(15):
                    raise TimeoutError("Group action did not reach the authorization lock")
        finally:
            connection.close()

    def create_group():
        close_old_connections()
        try:

            def observe(execute, sql, params, many, context):
                if "FOR UPDATE" in sql and "common_configurationstate" in sql:
                    attempted.set()
                return execute(sql, params, many, context)

            with connection.execute_wrapper(observe):
                return client.post(
                    "/admin/auth/group/add/",
                    {"name": "pending", "confirm": "on", "_save": "Save"},
                ).status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        revocation = executor.submit(revoke)
        try:
            assert locked.wait(15)
            creation = executor.submit(create_group)
            assert attempted.wait(15)
            assert not creation.done()
        finally:
            release.set()
        revocation.result(timeout=15)
        assert creation.result(timeout=15) == 403
    assert not Group.objects.exists() and not LogEntry.objects.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("targets", ["peer", "self"])
def test_competing_administrators_cannot_remove_each_other(
    monkeypatch: pytest.MonkeyPatch,
    targets: str,
) -> None:
    if connection.vendor != "postgresql":
        pytest.skip("Account administration requires PostgreSQL row locking")
    first = get_user_model().objects.create_superuser(username="first", password="test-password")
    second = get_user_model().objects.create_superuser(username="second", password="test-password")
    barrier = Barrier(2, timeout=15)
    original = AccountAdmin._lock_authorized_actor

    def synchronized(self, request):
        barrier.wait()
        original(self, request)

    monkeypatch.setattr(AccountAdmin, "_lock_authorized_actor", synchronized)

    def remove(actor, target):
        close_old_connections()
        try:
            client = Client()
            client.force_login(actor)
            response = client.post(
                f"/admin/auth/user/{target.pk}/change/", account_data(target, superuser=False)
            )
            return response.status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        if targets == "peer":
            jobs = [executor.submit(remove, first, second), executor.submit(remove, second, first)]
        else:
            jobs = [executor.submit(remove, first, first), executor.submit(remove, second, second)]
        results = [job.result(timeout=30) for job in jobs]
    assert sorted(results) == ([302, 403] if targets == "peer" else [200, 302])
    assert get_user_model().objects.filter(is_active=True, is_superuser=True).count() == 1
    assert LogEntry.objects.filter(action_flag=CHANGE).count() == 1
