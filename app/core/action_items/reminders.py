"""Due-soon and overdue reminders to action-item owners.

Overdue status itself is computed whenever an item is read; nothing here (or
anywhere) stores it, so it is correct even if this job never runs.

DELIVERY SEMANTICS
    1. Claim, in one transaction: for each item, record the due date a reminder
       of this kind is being sent for. Only unclaimed items are won, so two runs
       cannot both send.
    2. Send one digest per owner, outside any transaction.
    3. On a delivery failure, release that owner's claims so a retry sends them.
       On success, write history and audit entries.

    So each item gets at most one "due soon" and one "overdue" reminder per due
    date. If the process dies between claim and send, that reminder is lost
    rather than ever duplicated.

AUTHORIZATION
    An owner is emailed only if, right now, they are an active member holding
    `incident:read` on the item's project. The message carries the item's
    description, due date and a link -- never incident or postmortem text.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import date, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.action_items import repository, service
from app.core.tenancy import service as tenancy_service
from app.core.users import service as users_service
from app.database.session import set_tenant_context
from app.shared.config.logging import get_logger
from app.shared.config.settings import get_settings
from app.shared.email import EmailSender, email_delivery_configured, get_email_sender
from app.shared.email.templates import ActionItemReminderEntry, render_action_item_reminder_email
from app.shared.schemas import Identity

logger = get_logger(__name__)

SessionScope = Callable[[], AbstractAsyncContextManager[AsyncSession]]
_AGENT_NAME = "action_item_reminder"
_PAGE_SIZE = 500
#: Upper bound on one run per organization; the rest is picked up by the next run.
_MAX_PAGES = 20


@dataclass
class ReminderRunResult:
    skipped_reason: str | None = None
    emails_sent: int = 0
    items_reminded: int = 0
    emails_failed: int = 0
    #: Items due for a reminder whose owner may not currently receive it.
    items_without_eligible_owner: int = 0


@dataclass(frozen=True)
class _Pending:
    item_id: uuid.UUID
    incident_id: uuid.UUID
    kind: str
    description: str
    due_date: date


def reminders_disabled_reason(*, have_sender: bool = False) -> str | None:
    settings = get_settings()
    if not settings.action_ledger_enabled:
        return "ledger_disabled"
    if not settings.action_item_reminders_enabled:
        return "reminders_disabled"
    if not have_sender and not email_delivery_configured():
        return "email_not_configured"
    return None


async def _open_organization(session: AsyncSession, organization_id: uuid.UUID) -> None:
    # Raises `OrganizationSuspendedError` -- nothing may be processed or sent then.
    await tenancy_service.assert_organization_processing_allowed(session, organization_id)
    await set_tenant_context(session, organization_id)


async def _claim(
    session_scope: SessionScope, organization_id: uuid.UUID, today: date, result: ReminderRunResult
) -> list[tuple[users_service.AssignableMember, list[_Pending]]]:
    soon_until = today + timedelta(days=get_settings().action_item_due_soon_days)
    async with session_scope() as session:
        await _open_organization(session, organization_id)
        candidates = []
        for page in range(_MAX_PAGES):
            rows = await repository.list_reminder_candidates(
                session,
                organization_id,
                today=today,
                soon_until=soon_until,
                limit=_PAGE_SIZE,
                offset=page * _PAGE_SIZE,
            )
            candidates.extend(rows)
            if len(rows) < _PAGE_SIZE:
                break

        members: dict[tuple[uuid.UUID, uuid.UUID], users_service.AssignableMember | None] = {}
        eligible: dict[str, list] = {"overdue": [], "due_soon": []}
        for row in candidates:
            key = (row.owner_user_id, row.project_id)
            if key not in members:
                members[key] = await users_service.get_assignable_member(
                    session, organization_id, row.owner_user_id, row.project_id
                )
            if members[key] is None:
                result.items_without_eligible_owner += 1
                continue
            eligible["overdue" if row.due_date < today else "due_soon"].append(row)

        per_owner: dict[uuid.UUID, tuple[users_service.AssignableMember, list[_Pending]]] = {}
        for kind, rows in eligible.items():
            won = set(
                await repository.claim_reminders(
                    session, organization_id, [row.id for row in rows], kind=kind, today=today
                )
            )
            for row in rows:
                if row.id not in won:
                    continue
                member = members[(row.owner_user_id, row.project_id)]
                per_owner.setdefault(member.user_id, (member, []))[1].append(
                    _Pending(row.id, row.incident_id, kind, row.description, row.due_date)
                )
    return list(per_owner.values())


async def _release(
    session_scope: SessionScope, organization_id: uuid.UUID, pending: list[_Pending]
) -> None:
    async with session_scope() as session:
        await set_tenant_context(session, organization_id)
        for kind in {entry.kind for entry in pending}:
            await repository.release_reminders(
                session,
                organization_id,
                [entry.item_id for entry in pending if entry.kind == kind],
                kind=kind,
            )


async def _record_sent(
    session_scope: SessionScope,
    organization_id: uuid.UUID,
    owner_id: uuid.UUID,
    pending: list[_Pending],
) -> None:
    actor = Identity.for_agent(_AGENT_NAME, organization_id)
    async with session_scope() as session:
        await set_tenant_context(session, organization_id)
        for entry in pending:
            row = await repository.get_item(session, entry.item_id)
            if row is None:
                continue
            await service.record_change(
                session,
                actor,
                row,
                "reminder_sent",
                {
                    "reminder": {"from": None, "to": entry.kind},
                    "owner_user_id": {"from": str(owner_id), "to": str(owner_id)},
                },
            )


async def run_reminders(
    session_scope: SessionScope,
    organization_id: uuid.UUID,
    *,
    sender: EmailSender | None = None,
    today: date | None = None,
) -> ReminderRunResult:
    """Send every due reminder for one organization. Safe to run repeatedly."""
    result = ReminderRunResult(skipped_reason=reminders_disabled_reason(have_sender=sender is not None))
    if result.skipped_reason is not None:
        return result
    today = today or service.today_utc()
    batches = await _claim(session_scope, organization_id, today, result)
    base_url = get_settings().frontend_public_base_url.rstrip("/")

    for index, (member, pending) in enumerate(batches):
        try:
            async with session_scope() as session:
                await tenancy_service.assert_organization_processing_allowed(session, organization_id)
        except BaseException:
            # Suspended (or unverifiable) mid-run: give back everything not yet sent.
            await _release(session_scope, organization_id, [p for _m, ps in batches[index:] for p in ps])
            raise

        try:
            message = render_action_item_reminder_email(
                to=member.email,
                recipient_name=member.display_name,
                entries=[
                    ActionItemReminderEntry(
                        description=entry.description,
                        due_date=entry.due_date,
                        overdue=entry.kind == "overdue",
                        link=f"{base_url}/incidents/{entry.incident_id}?tab=postmortem",
                    )
                    for entry in sorted(pending, key=lambda p: (p.due_date, str(p.item_id)))
                ],
            )
            await (sender or get_email_sender()).send(message)
        except Exception as exc:  # noqa: BLE001 -- any failure means "not delivered"
            # No address or content in the log (see `EmailDeliveryError`).
            logger.warning(
                "action_item_reminder_delivery_failed",
                organization_id=str(organization_id),
                item_count=len(pending),
                error_type=type(exc).__name__,
            )
            await _release(session_scope, organization_id, pending)
            result.emails_failed += 1
            continue
        result.emails_sent += 1
        result.items_reminded += len(pending)
        try:
            await _record_sent(session_scope, organization_id, member.user_id, pending)
        except Exception as exc:  # noqa: BLE001 -- the email is already sent
            # The claim stands (no duplicate) and the remaining owners are still served.
            logger.error(
                "action_item_reminder_history_failed",
                organization_id=str(organization_id),
                item_count=len(pending),
                error_type=type(exc).__name__,
            )

    return result
