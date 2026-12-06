"""Administrative API uses the same confirmation and safety rules as Django admin."""

import pytest
from django.contrib.admin.models import LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from rest_framework.test import APIClient

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("configuration_state")]


def test_accounts_groups_and_password_are_confirmed_audited_and_redacted() -> None:
    admin = get_user_model().objects.create_superuser(
        username="admin-api", password="old-strong-password"
    )
    operator = get_user_model().objects.create_user(username="operator", is_staff=True)
    client = APIClient()
    client.force_authenticate(operator)
    assert client.get("/api/admin/accounts/").status_code == 403
    client.force_authenticate(admin)
    payload = {
        "username": "new-account",
        "password1": "a-strong-password-123",
        "password2": "a-strong-password-123",
        "confirm": True,
    }
    rejected = client.post("/api/admin/accounts/", {**payload, "confirm": False}, format="json")
    assert rejected.status_code == 400
    response = client.post("/api/admin/accounts/", payload, format="json")
    assert response.status_code == 201
    account_id = response.data["id"]
    assert payload["password1"] not in str(response.data)
    assert "password" not in response.data
    permission = Permission.objects.first()
    assert permission is not None
    group = client.post(
        "/api/admin/groups/",
        {"name": "reviewers", "permissions": [permission.pk], "confirm": True},
        format="json",
    )
    assert group.status_code == 201
    updated = client.patch(
        f"/api/admin/accounts/{account_id}/",
        {"is_staff": True, "groups": [group.data["id"]], "confirm": True},
        format="json",
    )
    assert updated.status_code == 200
    assert updated.data["groups"] == [group.data["id"]]
    changed = client.post(
        f"/api/admin/accounts/{account_id}/password/",
        {
            "password1": "another-strong-password-456",
            "password2": "another-strong-password-456",
            "confirm": True,
        },
        format="json",
    )
    assert changed.status_code == 200
    assert get_user_model().objects.get(pk=account_id).check_password(
        "another-strong-password-456"
    )
    assert client.delete(
        f"/api/admin/groups/{group.data['id']}/", {"confirm": True}, format="json"
    ).status_code == 204
    assert client.delete(f"/api/admin/accounts/{account_id}/").status_code == 405
    audit = " ".join(LogEntry.objects.values_list("change_message", flat=True))
    assert "strong-password" not in audit
    assert LogEntry.objects.count() == 5


def test_last_usable_superuser_cannot_be_degraded_or_lose_password() -> None:
    admin = get_user_model().objects.create_superuser(
        username="last-admin", password="a-strong-password-123"
    )
    client = APIClient()
    client.force_authenticate(admin)
    result = client.patch(
        f"/api/admin/accounts/{admin.pk}/",
        {"is_superuser": False, "confirm": True}, format="json",
    )
    assert result.status_code == 400
    result = client.post(
        f"/api/admin/accounts/{admin.pk}/password/",
        {"usable_password": False, "confirm": True}, format="json",
    )
    assert result.status_code == 400
    admin.refresh_from_db()
    assert admin.is_superuser and admin.has_usable_password()
    assert not LogEntry.objects.exists()


def test_admin_audit_does_not_expose_untrusted_log_messages() -> None:
    from django.contrib.admin.models import CHANGE
    from django.contrib.contenttypes.models import ContentType

    admin = get_user_model().objects.create_superuser(
        username="audit-api", password="old-strong-password"
    )
    LogEntry.objects.create(
        user=admin,
        content_type=ContentType.objects.get_for_model(admin),
        object_id="private-secret",
        object_repr="private-secret",
        action_flag=CHANGE,
        change_message="private-secret",
    )
    client = APIClient()
    client.force_authenticate(admin)
    response = client.get("/api/admin/audit/", {"kind": "actions"})
    assert response.status_code == 200 and response.data["total"] == 1
    assert "private-secret" not in str(response.data)
    assert client.get("/api/admin/audit/", {"kind": "unknown"}).status_code == 400


@pytest.mark.django_db(transaction=True)
def test_concurrent_api_demotions_preserve_last_superuser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from django.db import close_old_connections, connection

    from ciclosec.project import account_services

    if connection.vendor != "postgresql":
        pytest.skip("Account administration requires PostgreSQL row locking")
    users = [
        get_user_model().objects.create_superuser(username=name, password="strong-password-123")
        for name in ("api-first", "api-second")
    ]
    barrier = Barrier(2, timeout=15)
    original = account_services._lock_admin

    def synchronized(actor_id: int, channel: account_services.Channel) -> None:
        barrier.wait()
        original(actor_id, channel)

    monkeypatch.setattr(account_services, "_lock_admin", synchronized)

    def demote(user: object) -> int:
        close_old_connections()
        try:
            client = APIClient()
            client.force_authenticate(user)
            return client.patch(
                f"/api/admin/accounts/{user.pk}/",
                {"is_superuser": False, "confirm": True},
                format="json",
            ).status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(demote, users))
    assert sorted(results) == [200, 400]
    assert get_user_model().objects.filter(is_active=True, is_superuser=True).count() == 1
