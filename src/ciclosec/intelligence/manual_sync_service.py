"""Operator-only manual synchronization reservations and dispatch."""

from __future__ import annotations

import logging
from typing import Any
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, connection, transaction
from django.db.models import Q
from django.db.transaction import TransactionManagementError
from django.utils import timezone

from ciclosec.common.settings_service import lock_mcp_permission
from ciclosec.intelligence import tasks
from ciclosec.intelligence.coordination import PUBLICATION_ERRORS
from ciclosec.intelligence.models import AdvisoryRecord, ManualSyncAuditEntry, ManualSyncRequest

PROVIDER_TASKS: dict[str, Any] = {
    AdvisoryRecord.Provider.NVD: tasks.sync_nvd_task,
    AdvisoryRecord.Provider.OSV: tasks.sync_osv_task,
    AdvisoryRecord.Provider.GITHUB: tasks.sync_github_advisories_task,
    AdvisoryRecord.Provider.CISA_KEV: tasks.sync_cisa_kev_task,
    AdvisoryRecord.Provider.EPSS: tasks.sync_epss_task,
    AdvisoryRecord.Provider.DEBIAN_OSV: tasks.sync_debian_osv_task,
    AdvisoryRecord.Provider.UBUNTU_OSV: tasks.sync_ubuntu_osv_task,
    AdvisoryRecord.Provider.REDHAT_OSV: tasks.sync_redhat_osv_task,
    AdvisoryRecord.Provider.ALPINE_OSV: tasks.sync_alpine_osv_task,
}
logger = logging.getLogger(__name__)
ACTIVE_STATUSES = [
    ManualSyncRequest.Status.DISPATCHING,
    ManualSyncRequest.Status.QUEUED,
    ManualSyncRequest.Status.UNCERTAIN,
    ManualSyncRequest.Status.RUNNING,
    ManualSyncRequest.Status.RETRYING,
]
Reservation = tuple[str, ManualSyncRequest | None, bool]


class ManualSyncUnavailable(RuntimeError):
    """The database cannot safely reserve manual synchronizations."""


class ManualSyncConfirmationRequired(ValueError):
    """The operation requires an explicit boolean confirmation."""


class ManualSyncProviderInvalid(ValueError):
    """The requested provider is not supported for manual synchronization."""


def _authorize(actor: Any) -> None:
    if not (
        getattr(actor, "is_authenticated", False)
        and getattr(actor, "is_active", False)
        and (getattr(actor, "is_staff", False) or getattr(actor, "is_superuser", False))
        and getattr(actor, "pk", None) is not None
    ):
        raise PermissionDenied("An active authenticated operator is required.")


def _authorize_current(actor: Any, *, lock: bool = False, require_staff: bool = False) -> None:
    users = get_user_model().objects
    queryset = users.select_for_update() if lock else users.all()
    role = Q(is_staff=True) if require_staff else Q(is_staff=True) | Q(is_superuser=True)
    if not queryset.filter(role, pk=actor.pk, is_active=True).exists():
        raise PermissionDenied("An active authenticated operator is required.")


def _result(
    provider: str, reservation: ManualSyncRequest | None, *, duplicate: bool
) -> dict[str, Any]:
    state = reservation.status if reservation else "conflict"
    error = (
        {
            "uncertain": "delivery_uncertain",
            "failed": "task_failed",
            "conflict": "reservation_conflict",
        }.get(state)
        or (reservation.delivery_error if reservation else "")
        or None
    )
    return {
        "provider": provider,
        "id": reservation.pk if reservation else None,
        "task_id": str(reservation.task_id) if reservation else None,
        "status": state,
        "duplicate": duplicate,
        "error": error,
    }


def _reserve_manual_sync(
    *, actor_id: int, channel: str, providers: tuple[str, ...]
) -> list[Reservation]:
    if not connection.in_atomic_block:
        raise TransactionManagementError("Manual sync reservation requires a transaction.")
    reservations: list[Reservation] = []
    request_id = uuid4()
    for selected_provider in providers:
        try:
            with transaction.atomic():
                created = ManualSyncRequest.objects.create(
                    provider=selected_provider,
                    task_id=uuid4(),
                    status=ManualSyncRequest.Status.DISPATCHING,
                )
            reservations.append((selected_provider, created, False))
        except IntegrityError:
            existing = ManualSyncRequest.objects.filter(
                provider=selected_provider, status__in=ACTIVE_STATUSES
            ).first()
            reservations.append((selected_provider, existing, True))
    for provider, reservation, duplicate in reservations:
        if reservation is None:
            outcome = ManualSyncAuditEntry.Outcome.CONFLICT
        elif duplicate:
            outcome = ManualSyncAuditEntry.Outcome.DUPLICATE
        else:
            outcome = ManualSyncAuditEntry.Outcome.RESERVED
        ManualSyncAuditEntry.objects.create(
            request_id=request_id,
            actor_id=actor_id,
            channel=channel,
            provider=provider,
            reservation=reservation,
            outcome=outcome,
        )
    return reservations


def _dispatch_manual_sync(reservations: list[Reservation]) -> None:
    for provider, reservation, duplicate in reservations:
        if duplicate or reservation is None:
            continue
        try:
            PROVIDER_TASKS[provider].apply_async(task_id=str(reservation.task_id))
        except PUBLICATION_ERRORS:
            logger.error("Intelligence task delivery could not be confirmed for %s", provider)
            state = ManualSyncRequest.Status.UNCERTAIN
        else:
            state = ManualSyncRequest.Status.QUEUED
        ManualSyncRequest.objects.filter(
            pk=reservation.pk, status=ManualSyncRequest.Status.DISPATCHING
        ).update(status=state, updated_at=timezone.now())


def request_manual_sync(
    *,
    actor: Any,
    confirm: Any,
    channel: str = ManualSyncAuditEntry.Channel.INTERNAL,
    provider: str | None = None,
) -> dict[str, Any]:
    """Reserve and dispatch one or all providers; ambiguous delivery stays reserved.

    Must be called outside an existing transaction so reservations are committed
    before a broker can deliver the tasks.
    """
    _authorize(actor)
    if confirm is not True:
        raise ManualSyncConfirmationRequired("Explicit confirmation is required.")
    if channel not in ManualSyncAuditEntry.Channel.values:
        raise ValueError("Invalid manual synchronization channel.")
    if provider is not None and (not isinstance(provider, str) or provider not in PROVIDER_TASKS):
        raise ManualSyncProviderInvalid("Invalid intelligence provider.")
    if connection.vendor != "postgresql" or not connection.features.supports_partial_indexes:
        raise ManualSyncUnavailable(
            "The database cannot enforce manual synchronization reservations."
        )

    with transaction.atomic(durable=True):
        if channel == ManualSyncAuditEntry.Channel.MCP:
            lock_mcp_permission("allow_intelligence_sync")
        _authorize_current(
            actor, lock=True, require_staff=channel == ManualSyncAuditEntry.Channel.MCP
        )
        providers = (provider,) if provider is not None else tuple(PROVIDER_TASKS)
        reservations = _reserve_manual_sync(actor_id=actor.pk, channel=channel, providers=providers)

    _dispatch_manual_sync(reservations)

    results = []
    for provider, reservation, duplicate in reservations:
        if reservation is not None:
            reservation.refresh_from_db()
        results.append(_result(provider, reservation, duplicate=duplicate))
    return {"providers": results}


def get_manual_sync_status(*, actor: Any, require_staff: bool = False) -> dict[str, Any]:
    """Return the last observed manual task for each provider, without raw errors."""
    _authorize(actor)
    _authorize_current(actor, require_staff=require_staff)
    results = []
    for provider in PROVIDER_TASKS:
        reservation = ManualSyncRequest.objects.filter(provider=provider).order_by("-id").first()
        if reservation is None:
            results.append(
                {
                    "provider": provider,
                    "id": None,
                    "task_id": None,
                    "status": "never_requested",
                    "duplicate": False,
                    "error": None,
                }
            )
        else:
            results.append(_result(provider, reservation, duplicate=False))
    return {"providers": results}
