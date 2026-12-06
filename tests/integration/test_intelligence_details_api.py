"""Provider details are bounded and omit raw provider diagnostics."""

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from ciclosec.intelligence.models import IntelligenceSource, SyncRun
from ciclosec.mcp.server import get_intelligence_provider


@pytest.mark.django_db
@pytest.mark.usefixtures("configuration_state")
def test_provider_details_match_across_api_and_mcp_without_raw_errors() -> None:
    user = get_user_model().objects.create_user(username="provider-reader")
    IntelligenceSource.objects.create(
        provider="osv", last_error="private-raw-error",
        confirmed_cursor={"review_required": True, "secret": "private-cursor"},
    )
    run = SyncRun.objects.create(
        provider="osv", mode="incremental", status="partial",
        error_summary="private-raw-error", records_failed=2,
    )
    client = APIClient()
    assert client.get("/api/intelligence/providers/osv/").status_code == 403
    client.force_authenticate(user)
    response = client.get("/api/intelligence/providers/osv/?limit=1")
    assert response.status_code == 200
    assert response.data["review_required"] is True
    assert response.data["items"][0]["id"] == run.pk
    assert response.data["items"][0]["has_error"] is True
    assert "private-" not in str(response.data)
    assert "private-" not in get_intelligence_provider("osv", limit=1).model_dump_json()
    assert client.get("/api/intelligence/providers/invalid/").status_code == 404
