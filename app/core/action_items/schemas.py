"""Pydantic contracts for the action-item ledger."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from app.shared.schemas import ActionItemStatus

#: Bounds for NEW input only -- legacy JSON items were never length-limited.
MAX_DESCRIPTION_CHARS = 2000
MAX_OWNER_LABEL_CHARS = 200
MAX_REASON_CHARS = 1000
MAX_URL_CHARS = 2000


def validate_ticket_url(value: str) -> str:
    """An `https` link to an external ticket. Never fetched by the server; the
    restriction keeps `javascript:`/`data:` links and embedded credentials out
    of a value other people will click.
    """
    value = value.strip()
    if len(value) > MAX_URL_CHARS:
        raise ValueError(f"must be at most {MAX_URL_CHARS} characters")
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("must not contain spaces or control characters")
    parts = urlsplit(value)
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValueError("must be an https:// URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError("must not contain a user name or password")
    return value


def _non_blank_description(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("must not be blank")
    if len(value) > MAX_DESCRIPTION_CHARS:
        raise ValueError(f"must be at most {MAX_DESCRIPTION_CHARS} characters")
    return value


Description = Annotated[str, AfterValidator(_non_blank_description)]
TicketUrl = Annotated[str, AfterValidator(validate_ticket_url)]
OwnerLabel = Annotated[str, Field(max_length=MAX_OWNER_LABEL_CHARS)]


class ActionItemOwner(BaseModel):
    model_config = ConfigDict(frozen=True)

    user_id: uuid.UUID | None = None
    display_name: str | None = None
    label: str | None = None
    #: False when an assigned user is no longer an active member.
    active: bool = True


class ActionItemView(BaseModel):
    """One tracked action item, with what THIS caller may do to it."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    project_id: uuid.UUID
    incident_id: uuid.UUID
    postmortem_id: uuid.UUID
    description: str
    status: ActionItemStatus
    owner: ActionItemOwner
    due_date: date | None
    is_overdue: bool
    external_ticket_url: str | None
    completed_at: datetime | None
    cancelled_reason: str | None
    #: True once the postmortem is approved: the item is a commitment and is
    #: changed through this ledger rather than by editing the postmortem.
    tracked: bool
    version: int
    created_at: datetime
    updated_at: datetime
    #: Statuses this caller may move the item to (server-computed).
    allowed_statuses: list[ActionItemStatus]
    #: Whether this caller may edit description, owner, due date and ticket link.
    can_edit: bool


class ActionItemList(BaseModel):
    model_config = ConfigDict(frozen=True)

    #: False when `ACTION_LEDGER_ENABLED` is off; `items` is then empty.
    enabled: bool
    items: list[ActionItemView] = Field(default_factory=list)
    #: Whether this caller may add an item to the postmortem named in the filter.
    can_create: bool = False


class ActionItemFilter(BaseModel):
    status: ActionItemStatus | None = None
    owner: Annotated[str | None, Field(pattern="^me$")] = None
    overdue: bool = False
    project_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    postmortem_id: uuid.UUID | None = None
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class ActionItemCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: Description
    owner_user_id: uuid.UUID | None = None
    owner_label: OwnerLabel | None = None
    due_date: date | None = None
    external_ticket_url: TicketUrl | None = None


class ActionItemPatch(BaseModel):
    """Only fields present in the request change; `null` clears a nullable one."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    description: Description | None = None
    status: ActionItemStatus | None = None
    owner_user_id: uuid.UUID | None = None
    owner_label: OwnerLabel | None = None
    due_date: date | None = None
    external_ticket_url: TicketUrl | None = None
    cancelled_reason: Annotated[str, Field(max_length=MAX_REASON_CHARS)] | None = None


class ActionItemEventView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    event_type: str
    actor: str
    actor_name: str | None = None
    #: `{field: {"from": ..., "to": ...}}`
    changes: dict
    occurred_at: datetime
