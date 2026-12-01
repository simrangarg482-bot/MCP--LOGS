"""Prevention Ledger tables: postmortem action items as tracked records, plus
their append-only change history.

`action_items` rows are linked to their incident and postmortem through
COMPOSITE foreign keys, so the database itself guarantees an item's
`organization_id`/`project_id` match its incident and that its postmortem
belongs to that same incident -- whatever the application does.

`description`/`owner_label` deliberately have no maximum length here: legacy
JSON action items were never length-limited, and truncating or skipping them
during migration would lose data. New input is bounded in
`app.core.action_items.schemas`.
"""

import uuid
from datetime import date, datetime

from sqlalchemy import (
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


class ActionItemRecord(Base):
    """One corrective action from a postmortem (`app.core.action_items`)."""

    __tablename__ = "action_items"
    __table_args__ = (
        # Target of `action_item_events`' composite foreign key.
        UniqueConstraint("id", "organization_id", name="uq_action_items_id_organization"),
        ForeignKeyConstraint(
            ["incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_action_items_incident_same_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["postmortem_id", "organization_id", "incident_id"],
            ["postmortems.id", "postmortems.organization_id", "postmortems.incident_id"],
            name="fk_action_items_postmortem_same_incident",
            ondelete="RESTRICT",
        ),
        # Deferred: reordering draft items swaps positions within one transaction.
        UniqueConstraint(
            "postmortem_id",
            "position",
            name="uq_action_items_postmortem_position",
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint(
            "status IN ('open', 'in_progress', 'done', 'cancelled')",
            name="ck_action_items_status",
        ),
        CheckConstraint("char_length(btrim(description)) >= 1", name="ck_action_items_description"),
        CheckConstraint(
            "status <> 'cancelled' OR char_length(btrim(coalesce(cancelled_reason, ''))) >= 1",
            name="ck_action_items_cancel_reason",
        ),
        CheckConstraint(
            "origin IN ('postmortem_agent', 'manual', 'backfill')", name="ck_action_items_origin"
        ),
        Index("ix_action_items_org_project_status_due", "organization_id", "project_id", "status", "due_date"),
        Index("ix_action_items_org_owner_status", "organization_id", "owner_user_id", "status"),
        Index("ix_action_items_incident_id", "incident_id"),
        Index("ix_action_items_postmortem_id", "postmortem_id"),
        Index(
            "ix_action_items_org_due_unfinished",
            "organization_id",
            "due_date",
            postgresql_where=text("status IN ('open', 'in_progress') AND due_date IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    postmortem_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="open", server_default=text("'open'"))
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    #: Free text: a legacy owner string or a team name. Never mapped to a user by name.
    owner_label: Mapped[str | None] = mapped_column(Text, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    external_ticket_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancelled_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    #: Optimistic concurrency: incremented by every content change.
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    #: The due date a reminder has already been claimed for, per reminder kind.
    reminder_due_soon_for: Mapped[date | None] = mapped_column(Date, nullable=True)
    reminder_overdue_for: Mapped[date | None] = mapped_column(Date, nullable=True)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class ActionItemEvent(Base):
    """One change to an action item. Holds the free text (old/new description,
    cancellation reason) that org-wide audit metadata must not carry, so it is
    readable only through the item's own project-level authorization.

    Append-only: the application role is not granted UPDATE or DELETE.
    """

    __tablename__ = "action_item_events"
    __table_args__ = (
        Index("ix_action_item_events_item_occurred", "action_item_id", "occurred_at"),
        Index("ix_action_item_events_organization_id", "organization_id"),
        ForeignKeyConstraint(
            ["action_item_id", "organization_id"],
            ["action_items.id", "action_items.organization_id"],
            name="fk_action_item_events_item_same_organization",
            ondelete="CASCADE",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    action_item_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    changes: Mapped[dict] = mapped_column(JSONB, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.clock_timestamp()
    )
