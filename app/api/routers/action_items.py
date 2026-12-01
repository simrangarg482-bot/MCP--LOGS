"""Action-item ledger router (Prevention Ledger).

Owned by: app/api. Thin pass-through to `core.action_items.service`, which owns
every authorization decision; the organization always comes from the caller's
`Identity`. There is no delete endpoint: an item that will not be done is
cancelled, with a reason.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.api.deps import CurrentIdentity, DbSession
from app.core.action_items import service as action_items_service
from app.core.action_items.schemas import (
    ActionItemCreate,
    ActionItemEventView,
    ActionItemFilter,
    ActionItemList,
    ActionItemPatch,
    ActionItemView,
)

router = APIRouter(tags=["action-items"])


@router.get("/action-items", response_model=ActionItemList)
async def list_action_items(
    actor: CurrentIdentity,
    session: DbSession,
    query: Annotated[ActionItemFilter, Depends()],
) -> ActionItemList:
    """Tracked items the caller may see, earliest due date first. Returns
    `enabled: false` (and no items) when the ledger is switched off.
    """
    return await action_items_service.list_items(session, actor, query)


@router.get("/action-items/{item_id}", response_model=ActionItemView)
async def get_action_item(
    item_id: uuid.UUID, actor: CurrentIdentity, session: DbSession
) -> ActionItemView:
    return await action_items_service.get_item(session, actor, item_id)


@router.patch("/action-items/{item_id}", response_model=ActionItemView)
async def update_action_item(
    item_id: uuid.UUID, patch: ActionItemPatch, actor: CurrentIdentity, session: DbSession
) -> ActionItemView:
    return await action_items_service.update_item(session, actor, item_id, patch)


@router.get("/action-items/{item_id}/history", response_model=list[ActionItemEventView])
async def get_action_item_history(
    item_id: uuid.UUID, actor: CurrentIdentity, session: DbSession
) -> list[ActionItemEventView]:
    return await action_items_service.get_history(session, actor, item_id)


@router.post(
    "/postmortems/{postmortem_id}/action-items",
    response_model=ActionItemView,
    status_code=status.HTTP_201_CREATED,
)
async def add_action_item(
    postmortem_id: uuid.UUID, data: ActionItemCreate, actor: CurrentIdentity, session: DbSession
) -> ActionItemView:
    """Add a follow-up to an approved postmortem (drafts are edited through
    `PATCH /postmortems/{id}`).
    """
    return await action_items_service.add_item(session, actor, postmortem_id, data)
