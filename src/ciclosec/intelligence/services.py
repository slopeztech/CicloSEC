"""Read-only intelligence source freshness queries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from django.utils import timezone

from ciclosec.common.config import duration_seconds
from ciclosec.common.settings_service import get_effective_config
from ciclosec.intelligence.models import AdvisoryRecord, IntelligenceSource, SyncRun
from ciclosec.intelligence.providers import DISTRIBUTION_OSV_ECOSYSTEMS


@dataclass(frozen=True)
class SourceFreshness:
    """Current freshness view for one configured intelligence provider."""

    provider: str
    status: str
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    source_updated_at: datetime | None
    last_error: str
    coverage_basis: str = "unknown"
    coverage_start_at: datetime | None = None
    coverage_end_at: datetime | None = None
    coverage_complete: bool | None = None


def _cursor_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def _coverage_details(
    provider: str, cursor: dict[str, object]
) -> tuple[str, datetime | None, datetime | None, bool | None]:
    coverage_complete_value = cursor.get("coverage_complete")
    coverage_complete = (
        coverage_complete_value if isinstance(coverage_complete_value, bool) else None
    )
    if provider == AdvisoryRecord.Provider.CISA_KEV:
        return (
            "snapshot",
            None,
            _cursor_timestamp(cursor.get("date_released")),
            coverage_complete,
        )
    if provider == AdvisoryRecord.Provider.EPSS:
        return "local_aliases", None, None, coverage_complete
    if provider == AdvisoryRecord.Provider.OSV or provider in DISTRIBUTION_OSV_ECOSYSTEMS:
        coverage_end = _cursor_timestamp(cursor.get("modified_since"))
        resume = cursor.get("osv_resume")
        if coverage_complete is False and isinstance(resume, dict):
            coverage_end = _cursor_timestamp(resume.get("boundary")) or coverage_end
        return (
            "time_window",
            _cursor_timestamp(cursor.get("coverage_start")),
            coverage_end,
            coverage_complete,
        )
    if provider in {AdvisoryRecord.Provider.NVD, AdvisoryRecord.Provider.GITHUB}:
        return (
            "time_window",
            _cursor_timestamp(cursor.get("coverage_start")),
            _cursor_timestamp(cursor.get("modified_until")),
            coverage_complete,
        )
    return "unknown", None, None, coverage_complete


def get_source_freshness(provider: str, *, now: datetime | None = None) -> SourceFreshness:
    """Classify a source as unknown, current, stale, or unavailable."""
    source = IntelligenceSource.objects.filter(provider=provider).first()
    if source is None:
        return SourceFreshness(
            provider,
            IntelligenceSource.Status.UNKNOWN,
            None,
            None,
            None,
            "",
        )

    current_time = now or timezone.now()
    stale_after = duration_seconds(get_effective_config().intelligence.stale_after)
    if source.last_success_at is None:
        status = (
            IntelligenceSource.Status.UNAVAILABLE
            if source.status == IntelligenceSource.Status.UNAVAILABLE
            else IntelligenceSource.Status.UNKNOWN
        )
    elif (
        source.last_attempt_at is not None and source.last_attempt_at > source.last_success_at
    ) or (current_time - source.last_success_at).total_seconds() > stale_after:
        status = IntelligenceSource.Status.STALE
    else:
        status = IntelligenceSource.Status.CURRENT

    cursor = source.confirmed_cursor if isinstance(source.confirmed_cursor, dict) else {}
    coverage = _coverage_details(provider, cursor)
    return SourceFreshness(
        provider,
        status,
        source.last_attempt_at,
        source.last_success_at,
        source.source_updated_at,
        source.last_error,
        *coverage,
    )


def get_provider_details(provider: str, *, limit: int, offset: int) -> dict[str, object]:
    """Return bounded provider activity without raw errors, cursors or advisory records."""
    if provider not in AdvisoryRecord.Provider.values:
        raise ValueError("Invalid intelligence provider.")
    freshness = get_source_freshness(provider)
    source = IntelligenceSource.objects.filter(provider=provider).first()
    cursor = source.confirmed_cursor if source and isinstance(source.confirmed_cursor, dict) else {}
    records = AdvisoryRecord.objects.filter(provider=provider)
    runs = SyncRun.objects.filter(provider=provider).order_by("-started_at", "-id")
    return {
        "provider": provider,
        "status": freshness.status,
        "last_attempt_at": freshness.last_attempt_at,
        "last_success_at": freshness.last_success_at,
        "source_updated_at": freshness.source_updated_at,
        "coverage_basis": freshness.coverage_basis,
        "coverage_start_at": freshness.coverage_start_at,
        "coverage_end_at": freshness.coverage_end_at,
        "coverage_complete": freshness.coverage_complete,
        "review_required": cursor.get("review_required") is True,
        "record_count": records.count(),
        "active_record_count": records.filter(is_active=True).count(),
        "total": runs.count(),
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "id": run.pk, "status": run.status, "mode": run.mode,
                "started_at": run.started_at, "completed_at": run.completed_at,
                "records_fetched": run.records_fetched, "records_processed": run.records_processed,
                "records_failed": run.records_failed, "has_error": bool(run.error_summary),
            }
            for run in runs[offset:offset + limit]
        ],
    }
