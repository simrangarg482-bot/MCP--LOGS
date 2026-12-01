"""Persistence for the action-item ledger. Pure data access: no business rules.

Every query is explicitly filtered by organization in addition to row-level
security, matching the rest of this codebase.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Sequence
from datetime import date
from typing import Any

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models.core_models import Postmortem
from app.database.models.prevention_models import ActionItemEvent, ActionItemRecord

TRACKED_STATUSES: tuple[str, ...] = ("approved", "published")
UNFINISHED_STATUSES: tuple[str, ...] = ("open", "in_progress")
_REMINDER_COLUMNS = {
    "due_soon": ActionItemRecord.reminder_due_soon_for,
    "overdue": ActionItemRecord.reminder_overdue_for,
}


async def get_item(
    session: AsyncSession, item_id: uuid.UUID, *, for_update: bool = False
) -> ActionItemRecord | None:
    stmt = select(ActionItemRecord).where(ActionItemRecord.id == item_id)
    if for_update:
        # `populate_existing`: after taking the lock, never trust the identity map's older copy.
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalar_one_or_none()


async def list_for_postmortem(
    session: AsyncSession, postmortem_id: uuid.UUID
) -> Sequence[ActionItemRecord]:
    stmt = (
        select(ActionItemRecord)
        .where(ActionItemRecord.postmortem_id == postmortem_id)
        .order_by(ActionItemRecord.position, ActionItemRecord.created_at, ActionItemRecord.id)
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalars().all()


async def insert_item(session: AsyncSession, **values: Any) -> ActionItemRecord:
    row = ActionItemRecord(**values)
    session.add(row)
    await session.flush()
    await session.refresh(row)
    return row


async def update_item(session: AsyncSession, row: ActionItemRecord, **values: Any) -> ActionItemRecord:
    for key, value in values.items():
        setattr(row, key, value)
    await session.flush()
    await session.refresh(row)
    return row


async def delete_item(session: AsyncSession, row: ActionItemRecord) -> None:
    await session.execute(delete(ActionItemRecord).where(ActionItemRecord.id == row.id))
    session.expunge(row)


async def list_items(
    session: AsyncSession,
    organization_id: uuid.UUID,
    *,
    project_ids: Collection[uuid.UUID],
    today: date,
    status: str | None = None,
    owner_user_id: uuid.UUID | None = None,
    overdue: bool = False,
    incident_id: uuid.UUID | None = None,
    postmortem_id: uuid.UUID | None = None,
    limit: int = 50,
    offset: int = 0,
) -> Sequence[ActionItemRecord]:
    """Tracked items (approved/published postmortem) in `project_ids`, earliest due first.

    An empty `project_ids` returns nothing -- never "no restriction".
    """
    if not project_ids:
        return []
    stmt = (
        select(ActionItemRecord)
        .join(Postmortem, Postmortem.id == ActionItemRecord.postmortem_id)
        .where(
            ActionItemRecord.organization_id == organization_id,
            ActionItemRecord.project_id.in_(list(project_ids)),
            Postmortem.status.in_(TRACKED_STATUSES),
        )
    )
    if status is not None:
        stmt = stmt.where(ActionItemRecord.status == status)
    if owner_user_id is not None:
        stmt = stmt.where(ActionItemRecord.owner_user_id == owner_user_id)
    if overdue:
        stmt = stmt.where(
            ActionItemRecord.status.in_(UNFINISHED_STATUSES), ActionItemRecord.due_date < today
        )
    if incident_id is not None:
        stmt = stmt.where(ActionItemRecord.incident_id == incident_id)
    if postmortem_id is not None:
        stmt = stmt.where(ActionItemRecord.postmortem_id == postmortem_id)
    stmt = (
        stmt.order_by(
            ActionItemRecord.due_date.asc().nulls_last(),
            ActionItemRecord.created_at,
            ActionItemRecord.position,
            ActionItemRecord.id,
        )
        .limit(limit)
        .offset(offset)
    )
    return (await session.execute(stmt)).scalars().all()


# --- history -------------------------------------------------------------------


async def insert_event(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    action_item_id: uuid.UUID,
    event_type: str,
    actor: str,
    changes: dict,
) -> None:
    session.add(
        ActionItemEvent(
            organization_id=organization_id,
            action_item_id=action_item_id,
            event_type=event_type,
            actor=actor,
            changes=changes,
        )
    )
    await session.flush()


async def list_events(
    session: AsyncSession, organization_id: uuid.UUID, action_item_id: uuid.UUID, *, limit: int = 200
) -> Sequence[ActionItemEvent]:
    """Newest first."""
    stmt = (
        select(ActionItemEvent)
        .where(
            ActionItemEvent.organization_id == organization_id,
            ActionItemEvent.action_item_id == action_item_id,
        )
        .order_by(ActionItemEvent.occurred_at.desc(), ActionItemEvent.id)
        .limit(limit)
    )
    return (await session.execute(stmt)).scalars().all()


# --- reminders -------------------------------------------------------------------


def _reminder_due_clause(today: date, soon_until: date):
    return or_(
        and_(
            ActionItemRecord.due_date < today,
            ActionItemRecord.reminder_overdue_for.is_distinct_from(ActionItemRecord.due_date),
        ),
        and_(
            ActionItemRecord.due_date >= today,
            ActionItemRecord.due_date <= soon_until,
            ActionItemRecord.reminder_due_soon_for.is_distinct_from(ActionItemRecord.due_date),
        ),
    )


async def list_reminder_candidates(
    session: AsyncSession,
    organization_id: uuid.UUID,
    *,
    today: date,
    soon_until: date,
    limit: int,
    offset: int = 0,
) -> Sequence[ActionItemRecord]:
    stmt = (
        select(ActionItemRecord)
        .join(Postmortem, Postmortem.id == ActionItemRecord.postmortem_id)
        .where(
            ActionItemRecord.organization_id == organization_id,
            Postmortem.status.in_(TRACKED_STATUSES),
            ActionItemRecord.status.in_(UNFINISHED_STATUSES),
            ActionItemRecord.owner_user_id.is_not(None),
            _reminder_due_clause(today, soon_until),
        )
        .order_by(ActionItemRecord.due_date, ActionItemRecord.id)
        .limit(limit)
        .offset(offset)
        # Held until the claim commits, so a due date or status cannot change between
        # reading an item and claiming it. An item someone is editing right now is
        # skipped and picked up by the next run.
        .with_for_update(of=ActionItemRecord, skip_locked=True)
        .execution_options(populate_existing=True)
    )
    return (await session.execute(stmt)).scalars().all()


async def claim_reminders(
    session: AsyncSession,
    organization_id: uuid.UUID,
    item_ids: Collection[uuid.UUID],
    *,
    kind: str,
    today: date,
) -> list[uuid.UUID]:
    """Atomically mark a reminder of `kind` as taken for each item's CURRENT due
    date, returning only the ids this call won. Two concurrent runs can never
    both claim one. `updated_at` is deliberately preserved: a reminder is not a
    change to the item.
    """
    if not item_ids:
        return []
    column = _REMINDER_COLUMNS[kind]
    due = ActionItemRecord.due_date
    window = due < today if kind == "overdue" else due >= today
    stmt = (
        update(ActionItemRecord)
        .where(
            ActionItemRecord.organization_id == organization_id,
            ActionItemRecord.id.in_(list(item_ids)),
            ActionItemRecord.status.in_(UNFINISHED_STATUSES),
            window,
            column.is_distinct_from(due),
        )
        .values({column.key: due, "updated_at": ActionItemRecord.updated_at})
        .returning(ActionItemRecord.id)
        .execution_options(synchronize_session=False)
    )
    return list((await session.execute(stmt)).scalars().all())


async def release_reminders(
    session: AsyncSession, organization_id: uuid.UUID, item_ids: Collection[uuid.UUID], *, kind: str
) -> int:
    """Undo a claim whose delivery failed, so a later run tries again."""
    if not item_ids:
        return 0
    column = _REMINDER_COLUMNS[kind]
    stmt = (
        update(ActionItemRecord)
        .where(
            ActionItemRecord.organization_id == organization_id,
            ActionItemRecord.id.in_(list(item_ids)),
        )
        .values({column.key: None, "updated_at": ActionItemRecord.updated_at})
        .execution_options(synchronize_session=False)
    )
    return int((await session.execute(stmt)).rowcount or 0)


# --- migration support -------------------------------------------------------------


async def list_postmortems_with_item_counts(
    session: AsyncSession, organization_id: uuid.UUID
) -> list[tuple[uuid.UUID, int]]:
    """`(postmortem_id, ledger_row_count)` for every postmortem of the organization."""
    stmt = (
        select(Postmortem.id, func.count(ActionItemRecord.id))
        .outerjoin(ActionItemRecord, ActionItemRecord.postmortem_id == Postmortem.id)
        .where(Postmortem.organization_id == organization_id)
        .group_by(Postmortem.id)
        .order_by(Postmortem.id)
    )
    return [(row[0], int(row[1])) for row in (await session.execute(stmt)).all()]


async def count_open_owned_by(
    session: AsyncSession, user_id: uuid.UUID, organization_id: uuid.UUID
) -> int:
    stmt = select(func.count()).select_from(ActionItemRecord).where(
        ActionItemRecord.organization_id == organization_id,
        ActionItemRecord.owner_user_id == user_id,
        ActionItemRecord.status.in_(UNFINISHED_STATUSES),
    )
    return int((await session.execute(stmt)).scalar_one())


async def list_open_owned_by(
    session: AsyncSession, user_id: uuid.UUID, organization_id: uuid.UUID
) -> Sequence[ActionItemRecord]:
    stmt = select(ActionItemRecord).where(
        ActionItemRecord.organization_id == organization_id,
        ActionItemRecord.owner_user_id == user_id,
        ActionItemRecord.status.in_(UNFINISHED_STATUSES),
    )
    return (await session.execute(stmt)).scalars().all()
