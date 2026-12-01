"""arq task functions for agents/workers -- the Knowledge Gap Agent's
scheduled entry points.

Owned by: agents/workers. Same "thin wrapper, open own session, delegate
immediately" discipline as `app.ingestion.workers.tasks`'s module docstring
describes for its own tasks -- no business logic lives here, only session
lifecycle and arq retry/backoff bookkeeping.
"""

from __future__ import annotations

import uuid

import structlog
from arq.worker import Retry

from app.agents import service as agents_service
from app.core.action_items import reminders as action_item_reminders
from app.core.exceptions import OrganizationSuspendedError
from app.core.proactive import service as proactive_service
from app.core.tenancy import service as tenancy_service
from app.database.session import session_scope, set_tenant_context
from app.shared.backoff import full_jitter_backoff_seconds
from app.shared.config.logging import get_logger
from app.shared.schemas import Identity

logger = get_logger(__name__)

# Same bounded exponential backoff shape as
# `app.ingestion.workers.tasks.run_ingestion_job_task` -- see that
# function's docstring for why this task computes and requests its own
# defer via `Retry` rather than relying on arq's default (backoff-free)
# retry behavior.
_MAX_BACKOFF_SECONDS = 300


async def run_knowledge_gap_detection_task(ctx: dict, organization_id: str) -> None:
    """Run the Knowledge Gap Agent for one organization (passed as `str`,
    since arq job arguments are serialized -- converted back to a UUID here,
    at the boundary).

    Constructs `Identity.for_agent("knowledge_gap_agent", organization_id)`
    -- see `agents.service.detect_knowledge_gaps`'s docstring for why this
    mirrors `core.tenancy.service.update_connector_sync_status`'s identical
    precedent for a scheduled worker's system-triggered identity.

    Milestone 10 RLS note: unlike `app.ingestion.service._execute_ingestion_job`,
    this task already knows its `organization_id` from its own arq job
    argument -- no chicken-and-egg lookup needed -- so `set_tenant_context`
    is called immediately after opening the session, before the single
    `detect_knowledge_gaps` call that queries every RLS-protected table this
    pipeline touches.
    """
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        request_id=str(ctx.get("job_id", "")) or None,
        organization_id=organization_id,
    )
    try:
        try:
            async with session_scope() as session:
                org_uuid = uuid.UUID(organization_id)
                # Checked BEFORE the tenant context is set and before the agent (which reads the
                # organization's executions and calls an LLM) runs; `Identity.for_agent` bypasses
                # `resolve_identity`, so this is the gate for this job.
                await tenancy_service.assert_organization_processing_allowed(session, org_uuid)
                await set_tenant_context(session, org_uuid)
                actor = Identity.for_agent("knowledge_gap_agent", org_uuid)

                async def boundary_check() -> None:
                    await tenancy_service.assert_organization_processing_allowed(session, org_uuid)

                reports = await agents_service.detect_knowledge_gaps(
                    session, actor, boundary_check=boundary_check
                )
            logger.info(
                "knowledge_gap_detection_task_completed",
                organization_id=organization_id,
                report_count=len(reports),
            )
        except OrganizationSuspendedError:
            # Suspended after the job was queued, or during the run: a clean, NON-retriable end.
            # (A mid-run stop rolls the run's transaction back: no partial reports are kept.)
            logger.info(
                "knowledge_gap_detection_task_skipped_organization_suspended",
                organization_id=organization_id,
            )
            return
        except Exception as exc:
            attempt = ctx["job_try"]
            # Phase 6.2: full jitter -- see `app.ingestion.workers.tasks.
            # _schedule_retry`'s identical comment for why.
            defer_seconds = full_jitter_backoff_seconds(attempt, cap=_MAX_BACKOFF_SECONDS)
            logger.warning(
                "knowledge_gap_detection_task_retry_scheduled",
                organization_id=organization_id,
                attempt=attempt,
                defer_seconds=defer_seconds,
                error=str(exc),
            )
            raise Retry(defer=defer_seconds) from exc
    finally:
        structlog.contextvars.clear_contextvars()


async def scheduled_knowledge_gap_scan(ctx: dict) -> None:
    """Periodic scan (the cron entry point): enqueues one
    `run_knowledge_gap_detection_task` job per organization in the system.

    Enqueues rather than running each organization's detection inline, for
    the exact reason `app.ingestion.workers.tasks.scheduled_reconciliation`
    already enqueues per-connector rather than syncing inline: one
    organization's slower detection pass (larger `agent_executions` volume,
    more LLM topic-synthesis calls) must not block this scan from reaching
    every other organization, and each enqueued job gets its own
    independent retry/backoff.
    """
    async with session_scope() as session:
        organizations = await tenancy_service.list_processable_organizations(session)

    redis = ctx["redis"]
    for organization in organizations:
        await redis.enqueue_job("run_knowledge_gap_detection_task", str(organization.id))

    logger.info("knowledge_gap_scan_scheduled", organization_count=len(organizations))


async def run_pattern_detection_task(ctx: dict, organization_id: str) -> None:
    """Run every `core.proactive` detector for one organization (Priority
    6). Same shape as `run_knowledge_gap_detection_task` immediately above
    -- own session, `set_tenant_context` before any RLS-protected query,
    `Identity.for_agent(...)` only for the audit trail (`core.proactive.
    service.run_detection` itself runs unscoped -- see that function's own
    docstring for why detection and authorization are deliberately separate
    concerns).
    """
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        request_id=str(ctx.get("job_id", "")) or None,
        organization_id=organization_id,
    )
    try:
        try:
            async with session_scope() as session:
                org_uuid = uuid.UUID(organization_id)
                await tenancy_service.assert_organization_processing_allowed(session, org_uuid)
                await set_tenant_context(session, org_uuid)

                async def boundary_check() -> None:
                    await tenancy_service.assert_organization_processing_allowed(session, org_uuid)

                results = await proactive_service.run_detection(
                    session, organization_id=org_uuid, boundary_check=boundary_check
                )
            logger.info(
                "pattern_detection_task_completed",
                organization_id=organization_id,
                detector_count=len(results),
                candidate_count=sum(r.candidate_count for r in results),
                created_count=sum(r.created_count for r in results),
                deactivated_count=sum(r.deactivated_count for r in results),
                failed_detectors=[r.finding_type for r in results if r.error is not None],
            )
        except OrganizationSuspendedError:
            logger.info(
                "pattern_detection_task_skipped_organization_suspended",
                organization_id=organization_id,
            )
            return
        except Exception as exc:
            attempt = ctx["job_try"]
            defer_seconds = full_jitter_backoff_seconds(attempt, cap=_MAX_BACKOFF_SECONDS)
            logger.warning(
                "pattern_detection_task_retry_scheduled",
                organization_id=organization_id,
                attempt=attempt,
                defer_seconds=defer_seconds,
                error=str(exc),
            )
            raise Retry(defer=defer_seconds) from exc
    finally:
        structlog.contextvars.clear_contextvars()


async def scheduled_pattern_detection_scan(ctx: dict) -> None:
    """Periodic scan (the cron entry point): enqueues one
    `run_pattern_detection_task` job per organization.

    Enqueues rather than detecting inline -- the identical reasoning
    `scheduled_knowledge_gap_scan`/`scheduled_reconciliation` already give:
    one organization's pass must not block every other organization's, and
    each enqueued job gets its own independent retry/backoff. A single
    detector's exception inside `run_detection` is already caught and
    isolated per-finding-type (see that function's docstring); this task's
    own `try/except` only guards against something failing before/around
    that call (session setup, an unhandled bug), and retries the WHOLE
    organization's detection pass in that case -- reconciliation is
    idempotent, so a safe retry, not a partial-state risk.
    """
    async with session_scope() as session:
        organizations = await tenancy_service.list_processable_organizations(session)

    redis = ctx["redis"]
    for organization in organizations:
        await redis.enqueue_job("run_pattern_detection_task", str(organization.id))

    logger.info("pattern_detection_scan_scheduled", organization_count=len(organizations))


async def run_action_item_reminder_task(ctx: dict, organization_id: str) -> None:
    """Send one organization's due-soon/overdue action-item reminders
    (Prevention Ledger). `core.action_items.reminders` opens its own short,
    tenant-scoped transactions, because claims must be committed before any
    email is sent. A failed delivery releases its claim, so a retry resends
    only what was not delivered.
    """
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        request_id=str(ctx.get("job_id", "")) or None,
        organization_id=organization_id,
    )
    try:
        try:
            result = await action_item_reminders.run_reminders(
                session_scope, uuid.UUID(organization_id)
            )
        except OrganizationSuspendedError:
            logger.info(
                "action_item_reminder_task_skipped_organization_suspended",
                organization_id=organization_id,
            )
            return
        except Exception as exc:
            raise _reminder_retry(ctx, organization_id, type(exc).__name__) from exc
        logger.info(
            "action_item_reminder_task_completed",
            organization_id=organization_id,
            skipped_reason=result.skipped_reason,
            emails_sent=result.emails_sent,
            items_reminded=result.items_reminded,
            emails_failed=result.emails_failed,
            items_without_eligible_owner=result.items_without_eligible_owner,
        )
        if result.emails_failed:
            raise _reminder_retry(ctx, organization_id, "email_delivery_failed")
    finally:
        structlog.contextvars.clear_contextvars()


def _reminder_retry(ctx: dict, organization_id: str, reason: str) -> Retry:
    attempt = ctx["job_try"]
    defer_seconds = full_jitter_backoff_seconds(attempt, cap=_MAX_BACKOFF_SECONDS)
    logger.warning(
        "action_item_reminder_task_retry_scheduled",
        organization_id=organization_id,
        attempt=attempt,
        defer_seconds=defer_seconds,
        reason=reason,
    )
    return Retry(defer=defer_seconds)


async def scheduled_action_item_reminder_scan(ctx: dict) -> None:
    """Daily cron entry point: one reminder job per processable organization, or
    nothing at all while reminders cannot be sent.
    """
    reason = action_item_reminders.reminders_disabled_reason()
    if reason is not None:
        logger.info("action_item_reminder_scan_skipped", reason=reason)
        return
    async with session_scope() as session:
        organizations = await tenancy_service.list_processable_organizations(session)

    redis = ctx["redis"]
    for organization in organizations:
        await redis.enqueue_job("run_action_item_reminder_task", str(organization.id))

    logger.info("action_item_reminder_scan_scheduled", organization_count=len(organizations))
