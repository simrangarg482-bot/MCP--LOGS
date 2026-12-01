"""Business rules and authorization for the action-item ledger.

TWO SOURCES, ONE AT A TIME
    * Draft / in-review postmortem: the JSON `postmortems.action_items` is what
      people author (`PATCH /postmortems/{id}`); `sync_draft_items` keeps ledger
      rows in step with it. This happens whether or not the ledger is enabled.
    * Approved / published postmortem: the rows are the commitments. They change
      only through this module, which rewrites the JSON as a *mirror* so that a
      previous application version (and `ACTION_LEDGER_ENABLED=false`) still
      shows current data. The mirror omits cancelled items: older code rejects
      the "cancelled" value, and calling them anything else would be false.

AUTHORIZATION
    Reading needs `incident:read` on the item's project (an unfinished,
    unapproved item additionally needs `postmortem:write`/`approve`). An item a
    caller may not read reports as not found. Writes need a human identity:

    | change                                  | who                          |
    |-----------------------------------------|------------------------------|
    | open <-> in_progress, -> done           | owner, or `postmortem:write` |
    | done -> open                            | `postmortem:write`           |
    | -> cancelled (reason required), reopen  | `postmortem:approve`         |
    | description, owner, due date, link, add | `postmortem:write`           |
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, date, datetime
from typing import Any

from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.action_items import repository
from app.core.action_items.schemas import (
    MAX_DESCRIPTION_CHARS,
    MAX_OWNER_LABEL_CHARS,
    ActionItemCreate,
    ActionItemEventView,
    ActionItemFilter,
    ActionItemList,
    ActionItemOwner,
    ActionItemPatch,
    ActionItemView,
    validate_ticket_url,
)
from app.core.audit.service import record_audit_event
from app.core.exceptions import ConflictError, NotFoundError, PermissionDeniedError, ValidationError
from app.core.incidents import repository as incidents_repository
from app.core.incidents.schemas import ActionItem, Postmortem
from app.core.tenancy import service as tenancy_service
from app.core.users import service as users_service
from app.database.models.prevention_models import ActionItemRecord
from app.shared.config.logging import get_logger
from app.shared.config.settings import get_settings
from app.shared.schemas import Identity

logger = get_logger(__name__)

READ_PERMISSION = "incident:read"
WRITE_PERMISSION = "postmortem:write"
APPROVE_PERMISSION = "postmortem:approve"
_RESOURCE_TYPE = "action_item"

#: Structurally legal status changes; who may make each one is `_may_transition`.
_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "open": ("in_progress", "done", "cancelled"),
    "in_progress": ("open", "done", "cancelled"),
    "done": ("open",),
    "cancelled": ("open",),
}
#: Fields recorded in history; the second group is also safe for org-wide audit metadata.
_EDITABLE_FIELDS = ("description", "owner_user_id", "owner_label", "due_date", "external_ticket_url")
_AUDIT_VALUE_FIELDS = ("status", "owner_user_id", "due_date")


def ledger_enabled() -> bool:
    return get_settings().action_ledger_enabled


def today_utc() -> date:
    return datetime.now(UTC).date()


def is_overdue(status: str, due_date: date | None, today: date) -> bool:
    return status in repository.UNFINISHED_STATUSES and due_date is not None and due_date < today


# --------------------------------------------------------------------------
# permissions
# --------------------------------------------------------------------------


def _may_transition(actor: Identity, row: ActionItemRecord, target: str) -> bool:
    project_id = row.project_id
    if "cancelled" in (row.status, target):
        return actor.has_permission(APPROVE_PERMISSION, project_id=project_id)
    writes = actor.has_permission(WRITE_PERMISSION, project_id=project_id)
    if row.status == "done":
        return writes
    return writes or (actor.user_id is not None and row.owner_user_id == actor.user_id)


def allowed_statuses(actor: Identity, row: ActionItemRecord, *, tracked: bool) -> list[str]:
    if not tracked or actor.user_id is None:
        return []
    if not actor.has_permission(READ_PERMISSION, project_id=row.project_id):
        return []
    return [target for target in _TRANSITIONS[row.status] if _may_transition(actor, row, target)]


def _can_edit(actor: Identity, row: ActionItemRecord, *, tracked: bool) -> bool:
    return (
        tracked
        and actor.user_id is not None
        and row.status != "cancelled"
        and actor.has_permission(READ_PERMISSION, project_id=row.project_id)
        and actor.has_permission(WRITE_PERMISSION, project_id=row.project_id)
    )


def _sees_untracked(actor: Identity, project_id: uuid.UUID) -> bool:
    return actor.has_permission(WRITE_PERMISSION, project_id=project_id) or actor.has_permission(
        APPROVE_PERMISSION, project_id=project_id
    )


# --------------------------------------------------------------------------
# JSON <-> rows
# --------------------------------------------------------------------------


def item_to_json(item: ActionItem) -> dict[str, Any]:
    """The stored JSON shape. `description`/`owner`/`status` are always present
    (the pre-ledger shape); newer keys only when set.
    """
    data = item.model_dump(mode="json")
    return {
        key: value
        for key, value in data.items()
        if key in ("description", "owner", "status") or value is not None
    }


def _row_to_item(row: ActionItemRecord) -> ActionItem:
    return ActionItem(
        id=row.id,
        description=row.description,
        owner=row.owner_label,
        status=row.status,
        due_date=row.due_date,
        owner_user_id=row.owner_user_id,
        external_ticket_url=row.external_ticket_url,
        version=row.version,
    )


def mirror_from_rows(rows: Sequence[ActionItemRecord]) -> list[dict[str, Any]]:
    return [item_to_json(_row_to_item(row)) for row in rows if row.status != "cancelled"]


def parse_json_items(raw: Any) -> list[ActionItem] | None:
    """Legacy JSON as `ActionItem`s, or None if any element cannot be read
    faithfully -- callers then leave that postmortem's JSON alone entirely.
    """
    if raw is None:
        return []
    if not isinstance(raw, list):
        return None
    try:
        return [ActionItem.model_validate(element) for element in raw]
    except PydanticValidationError:
        return None


def _json_safe(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, date):
        return value.isoformat()
    return value


def _diff(row: ActionItemRecord, values: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        field: {"from": _json_safe(getattr(row, field)), "to": _json_safe(value)}
        for field, value in values.items()
        if getattr(row, field) != value
    }


async def record_change(
    session: AsyncSession,
    actor: Identity,
    row: ActionItemRecord,
    event_type: str,
    changes: dict[str, dict[str, Any]],
) -> None:
    """History (project-gated, includes free text) plus the org-wide audit entry
    (identifiers and structured values only).
    """
    await repository.insert_event(
        session,
        organization_id=row.organization_id,
        action_item_id=row.id,
        event_type=event_type,
        actor=actor.audit_tag,
        changes=changes,
    )
    await _audit(session, actor, row, event_type, changes)


async def _audit(
    session: AsyncSession,
    actor: Identity,
    row: ActionItemRecord,
    event_type: str,
    changes: dict[str, dict[str, Any]],
) -> None:
    metadata: dict[str, Any] = {
        "organization_id": str(row.organization_id),
        "project_id": str(row.project_id),
        "incident_id": str(row.incident_id),
        "changed_fields": sorted(changes),
    }
    for field in _AUDIT_VALUE_FIELDS:
        if field in changes:
            metadata[field] = changes[field]
    await record_audit_event(
        session,
        actor,
        action=f"action_item.{event_type}",
        resource_type=_RESOURCE_TYPE,
        resource_id=row.id,
        metadata=metadata,
    )


async def _require_assignable(
    session: AsyncSession, organization_id: uuid.UUID, user_id: uuid.UUID, project_id: uuid.UUID
) -> None:
    if await users_service.get_assignable_member(session, organization_id, user_id, project_id) is None:
        raise ValidationError(
            "The owner must be an active member who can view this project's incidents.",
            error_code="action_item.invalid_owner",
            detail={"owner_user_id": str(user_id)},
        )


async def _validate_draft_values(
    session: AsyncSession,
    organization_id: uuid.UUID,
    project_id: uuid.UUID,
    values: dict[str, Any],
    row: ActionItemRecord | None,
) -> None:
    """Bounds apply only to values that actually change, so legacy long text can
    be saved back unchanged.
    """

    def changed(field: str) -> bool:
        return field in values and (row is None or getattr(row, field) != values[field])

    if changed("status") and values["status"] == "cancelled":
        raise ValidationError(
            "Remove the item from the draft instead of cancelling it.",
            error_code="action_item.cancel_requires_approval",
        )
    if changed("description") and len(values["description"]) > MAX_DESCRIPTION_CHARS:
        raise ValidationError(
            f"An action item description is limited to {MAX_DESCRIPTION_CHARS} characters.",
            error_code="action_item.description_too_long",
        )
    if changed("owner_label") and len(values["owner_label"] or "") > MAX_OWNER_LABEL_CHARS:
        raise ValidationError(
            f"An owner name is limited to {MAX_OWNER_LABEL_CHARS} characters.",
            error_code="action_item.owner_label_too_long",
        )
    if changed("external_ticket_url") and values["external_ticket_url"] is not None:
        try:
            values["external_ticket_url"] = validate_ticket_url(values["external_ticket_url"])
        except ValueError as exc:
            raise ValidationError(
                f"The ticket link {exc}.", error_code="action_item.invalid_url"
            ) from exc
    if changed("owner_user_id") and values["owner_user_id"] is not None:
        await _require_assignable(session, organization_id, values["owner_user_id"], project_id)


async def sync_draft_items(
    session: AsyncSession,
    actor: Identity,
    postmortem_row: Any,
    items: Sequence[ActionItem],
    *,
    project_id: uuid.UUID,
    origin: str,
    validate: bool,
) -> list[dict[str, Any]]:
    """Make the ledger rows of one postmortem match `items`, returning the JSON
    to store (same order, now carrying row ids).

    Items are matched to rows by id, else by identical description and owner (an
    older client sends no ids). A field the caller did not send is left alone.
    Blank items stay in the draft JSON but get no row. Rows with no matching item
    are deleted -- a draft item was never a commitment.

    `validate=True` for input from a person; False when re-reading stored JSON.
    """
    rows = list(await repository.list_for_postmortem(session, postmortem_row.id))
    unused = {row.id: row for row in rows}
    matches: dict[int, ActionItemRecord] = {}
    for index, item in enumerate(items):
        if item.id is not None and item.id in unused and item.description.strip():
            matches[index] = unused.pop(item.id)
    for index, item in enumerate(items):
        if index in matches or not item.description.strip():
            continue
        for row in list(unused.values()):
            if row.description == item.description and row.owner_label == item.owner:
                matches[index] = unused.pop(row.id)
                break

    stored: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not item.description.strip():
            stored.append(item_to_json(item.model_copy(update={"id": None, "version": None})))
            continue
        row = matches.get(index)
        sent = item.model_fields_set
        values: dict[str, Any] = {"description": item.description}
        if row is None or "owner" in sent:
            values["owner_label"] = item.owner
        if row is None or "status" in sent:
            values["status"] = item.status
        for field in ("due_date", "owner_user_id", "external_ticket_url"):
            if row is None or field in sent:
                values[field] = getattr(item, field)
        if validate:
            await _validate_draft_values(
                session, postmortem_row.organization_id, project_id, values, row
            )

        if row is None:
            status = values["status"]
            row = await repository.insert_item(
                session,
                organization_id=postmortem_row.organization_id,
                project_id=project_id,
                incident_id=postmortem_row.incident_id,
                postmortem_id=postmortem_row.id,
                position=index,
                origin=origin,
                created_by=actor.audit_tag,
                # A completion date is known only when someone completes it here.
                completed_at=datetime.now(UTC) if status == "done" and validate else None,
                cancelled_reason=None,
                **values,
            )
            created = {k: {"from": None, "to": _json_safe(v)} for k, v in values.items() if v is not None}
            await record_change(session, actor, row, "created", created)
        else:
            changes = _diff(row, values)
            updates: dict[str, Any] = {field: values[field] for field in changes}
            if "status" in changes:
                updates["completed_at"] = datetime.now(UTC) if values["status"] == "done" else None
            if changes:
                updates["version"] = row.version + 1
            if row.position != index:
                updates["position"] = index
            if updates:
                row = await repository.update_item(session, row, **updates)
            if changes:
                event = "status_changed" if "status" in changes else "updated"
                await record_change(session, actor, row, event, changes)
        stored.append(item_to_json(_row_to_item(row)))

    for row in unused.values():
        await _audit(session, actor, row, "deleted_draft", {})
        await repository.delete_item(session, row)
    return stored


def origin_for(generated_by: str) -> str:
    return "postmortem_agent" if generated_by.startswith("agent:") else "manual"


async def sync_on_approval(
    session: AsyncSession, actor: Identity, postmortem_row: Any, project_id: uuid.UUID
) -> list[dict[str, Any]] | None:
    """Called as a draft becomes approved: guarantee its items exist as rows.
    Returns the JSON to store, or None to leave unreadable legacy JSON as it is
    (approval is never blocked by it).
    """
    items = parse_json_items(postmortem_row.action_items)
    if items is None:
        logger.warning("action_items_unreadable_at_approval", postmortem_id=str(postmortem_row.id))
        return None
    stored = await sync_draft_items(
        session,
        actor,
        postmortem_row,
        items,
        project_id=project_id,
        origin=origin_for(postmortem_row.generated_by),
        validate=False,
    )
    return [element for element in stored if str(element["description"]).strip()]


async def project_postmortem(session: AsyncSession, postmortem: Postmortem) -> Postmortem:
    """For an approved postmortem with the ledger on, show the rows (including
    cancelled ones) instead of the JSON mirror. Anything not yet backfilled
    keeps showing its JSON.
    """
    if not ledger_enabled() or postmortem.status not in repository.TRACKED_STATUSES:
        return postmortem
    rows = await repository.list_for_postmortem(session, postmortem.id)
    if not rows:
        return postmortem
    return postmortem.model_copy(update={"action_items": [_row_to_item(row) for row in rows]})


# --------------------------------------------------------------------------
# ledger API
# --------------------------------------------------------------------------


def _require_enabled() -> None:
    if not ledger_enabled():
        raise ConflictError(
            "The action-item ledger is not enabled.", error_code="action_ledger.disabled"
        )


def _require_human(actor: Identity) -> None:
    if actor.user_id is None:
        raise ValidationError(
            "Only a user identity can change an action item.",
            error_code="action_item.invalid_actor",
        )


def _item_not_found(item_id: uuid.UUID) -> NotFoundError:
    return NotFoundError(
        "Action item not found.",
        error_code="action_item.not_found",
        detail={"action_item_id": str(item_id)},
    )


async def _views(
    session: AsyncSession,
    actor: Identity,
    rows: Sequence[ActionItemRecord],
    *,
    tracked: bool,
) -> list[ActionItemView]:
    owner_ids = {row.owner_user_id for row in rows if row.owner_user_id is not None}
    members = await users_service.get_member_summaries(session, actor.organization_id, owner_ids)
    today = today_utc()
    views = []
    for row in rows:
        name, active = (None, True)
        if row.owner_user_id is not None:
            name, active = members.get(row.owner_user_id, (None, False))
        views.append(
            ActionItemView(
                id=row.id,
                organization_id=row.organization_id,
                project_id=row.project_id,
                incident_id=row.incident_id,
                postmortem_id=row.postmortem_id,
                description=row.description,
                status=row.status,
                owner=ActionItemOwner(
                    user_id=row.owner_user_id,
                    display_name=name,
                    label=row.owner_label,
                    active=active,
                ),
                due_date=row.due_date,
                is_overdue=tracked and is_overdue(row.status, row.due_date, today),
                external_ticket_url=row.external_ticket_url,
                completed_at=row.completed_at,
                cancelled_reason=row.cancelled_reason,
                tracked=tracked,
                version=row.version,
                created_at=row.created_at,
                updated_at=row.updated_at,
                allowed_statuses=allowed_statuses(actor, row, tracked=tracked),
                can_edit=_can_edit(actor, row, tracked=tracked),
            )
        )
    return views


async def _load_readable(
    session: AsyncSession, actor: Identity, item_id: uuid.UUID
) -> tuple[ActionItemRecord, bool]:
    """`(row, tracked)`, or `NotFoundError` for anything the actor may not read."""
    row = await repository.get_item(session, item_id)
    if (
        row is None
        or row.organization_id != actor.organization_id
        or not actor.has_permission(READ_PERMISSION, project_id=row.project_id)
    ):
        raise _item_not_found(item_id)
    postmortem = await incidents_repository.get_postmortem_by_id(session, row.postmortem_id)
    tracked = postmortem is not None and postmortem.status in repository.TRACKED_STATUSES
    if not tracked and not _sees_untracked(actor, row.project_id):
        raise _item_not_found(item_id)
    return row, tracked


async def list_items(session: AsyncSession, actor: Identity, query: ActionItemFilter) -> ActionItemList:
    """Tracked items in the projects whose incidents this actor may read. The
    project restriction is applied in SQL, so pagination is exact.
    """
    if not ledger_enabled():
        return ActionItemList(enabled=False)
    project_ids = await tenancy_service.list_permitted_project_ids(session, actor, READ_PERMISSION)
    if query.project_id is not None:
        project_ids = [pid for pid in project_ids if pid == query.project_id]

    can_create = False
    if query.postmortem_id is not None:
        postmortem = await incidents_repository.get_postmortem_by_id(session, query.postmortem_id)
        if (
            actor.user_id is not None
            and postmortem is not None
            and postmortem.organization_id == actor.organization_id
            and postmortem.status in repository.TRACKED_STATUSES
        ):
            incident = await incidents_repository.get_incident_by_id(session, postmortem.incident_id)
            can_create = (
                incident is not None
                and incident.project_id in project_ids
                and actor.has_permission(WRITE_PERMISSION, project_id=incident.project_id)
            )

    if query.owner == "me" and actor.user_id is None:
        return ActionItemList(enabled=True)
    rows = await repository.list_items(
        session,
        actor.organization_id,
        project_ids=project_ids,
        today=today_utc(),
        status=query.status,
        owner_user_id=actor.user_id if query.owner == "me" else None,
        overdue=query.overdue,
        incident_id=query.incident_id,
        postmortem_id=query.postmortem_id,
        limit=query.limit,
        offset=query.offset,
    )
    return ActionItemList(
        enabled=True, items=await _views(session, actor, rows, tracked=True), can_create=can_create
    )


async def get_item(session: AsyncSession, actor: Identity, item_id: uuid.UUID) -> ActionItemView:
    _require_enabled()
    row, tracked = await _load_readable(session, actor, item_id)
    return (await _views(session, actor, [row], tracked=tracked))[0]


async def get_history(
    session: AsyncSession, actor: Identity, item_id: uuid.UUID
) -> list[ActionItemEventView]:
    _require_enabled()
    row, _tracked = await _load_readable(session, actor, item_id)
    events = await repository.list_events(session, actor.organization_id, row.id)
    user_ids = {
        uuid.UUID(event.actor.removeprefix("user:"))
        for event in events
        if event.actor.startswith("user:")
    }
    members = await users_service.get_member_summaries(session, actor.organization_id, user_ids)
    views = []
    for event in events:
        name = None
        if event.actor.startswith("user:"):
            name = members.get(uuid.UUID(event.actor.removeprefix("user:")), (None, False))[0]
        views.append(
            ActionItemEventView(
                id=event.id,
                event_type=event.event_type,
                actor=event.actor,
                actor_name=name,
                changes=event.changes,
                occurred_at=event.occurred_at,
            )
        )
    return views


async def _refresh_mirror(session: AsyncSession, postmortem_id: uuid.UUID) -> None:
    rows = await repository.list_for_postmortem(session, postmortem_id)
    await incidents_repository.update_postmortem(
        session, postmortem_id, action_items=mirror_from_rows(rows)
    )


async def update_item(
    session: AsyncSession, actor: Identity, item_id: uuid.UUID, patch: ActionItemPatch
) -> ActionItemView:
    _require_enabled()
    _require_human(actor)
    row, tracked = await _load_readable(session, actor, item_id)
    if not tracked:
        raise ConflictError(
            "This item belongs to an unapproved postmortem; edit the postmortem instead.",
            error_code="action_item.not_tracked",
        )
    # Every ledger write locks the parent postmortem, so the JSON mirror can never
    # be rebuilt from a stale set of rows; then re-read the item under its own lock.
    await incidents_repository.lock_postmortem(session, row.postmortem_id)
    row = await repository.get_item(session, item_id, for_update=True)
    if row is None:
        raise _item_not_found(item_id)
    if patch.expected_version != row.version:
        raise ConflictError(
            "This action item was changed by someone else. Reload and try again.",
            error_code="action_item.version_conflict",
            detail={"current_version": row.version},
        )

    sent = patch.model_dump(exclude_unset=True, exclude={"expected_version"})
    for required in ("description", "status"):
        if required in sent and sent[required] is None:
            raise ValidationError(
                f"{required} cannot be cleared.", error_code="action_item.field_required"
            )
    if "owner_label" in sent:
        sent["owner_label"] = (sent["owner_label"] or "").strip() or None
    reason = (sent.pop("cancelled_reason", None) or "").strip() or None

    changes = _diff(row, sent)
    updates: dict[str, Any] = {field: sent[field] for field in changes}
    target = updates.get("status")
    if reason is not None and target != "cancelled" and reason != row.cancelled_reason:
        raise ValidationError(
            "A cancellation reason can only be given when cancelling an item.",
            error_code="action_item.unexpected_reason",
        )
    if target is not None:
        if target not in _TRANSITIONS[row.status]:
            raise ConflictError(
                f"An item cannot move from {row.status} to {target}.",
                error_code="action_item.invalid_transition",
                detail={"from": row.status, "to": target},
            )
        if not _may_transition(actor, row, target):
            raise PermissionDeniedError(
                "You do not have permission to make this status change.",
                error_code="permission_denied",
            )
        if target == "cancelled" and reason is None:
            raise ValidationError(
                "A reason is required to cancel an action item.",
                error_code="action_item.reason_required",
            )

    if set(updates) & set(_EDITABLE_FIELDS):
        if not actor.has_permission(WRITE_PERMISSION, project_id=row.project_id):
            raise PermissionDeniedError(
                "You do not have permission to edit this action item.",
                error_code="permission_denied",
                detail={"required_permission": WRITE_PERMISSION},
            )
        if row.status == "cancelled" and target is None:
            raise ConflictError(
                "Reopen this cancelled item before editing it.",
                error_code="action_item.cancelled",
            )
    if updates.get("owner_user_id") is not None:
        await _require_assignable(session, row.organization_id, updates["owner_user_id"], row.project_id)

    if not updates:
        return (await _views(session, actor, [row], tracked=True))[0]

    event_type = "updated"
    if target is not None:
        updates["completed_at"] = datetime.now(UTC) if target == "done" else None
        updates["cancelled_reason"] = reason if target == "cancelled" else None
        if updates["cancelled_reason"] != row.cancelled_reason:
            changes["cancelled_reason"] = {
                "from": row.cancelled_reason,
                "to": updates["cancelled_reason"],
            }
        if target == "cancelled":
            event_type = "cancelled"
        elif row.status in ("done", "cancelled"):
            event_type = "reopened"
        else:
            event_type = "status_changed"
    updates["version"] = row.version + 1
    row = await repository.update_item(session, row, **updates)
    await record_change(session, actor, row, event_type, changes)
    await _refresh_mirror(session, row.postmortem_id)
    return (await _views(session, actor, [row], tracked=True))[0]


async def add_item(
    session: AsyncSession, actor: Identity, postmortem_id: uuid.UUID, data: ActionItemCreate
) -> ActionItemView:
    """Add a follow-up to an approved postmortem."""
    _require_enabled()
    _require_human(actor)
    not_found = NotFoundError(
        "Postmortem not found.",
        error_code="postmortem.not_found",
        detail={"postmortem_id": str(postmortem_id)},
    )
    postmortem = await incidents_repository.get_postmortem_by_id(session, postmortem_id)
    if postmortem is None or postmortem.organization_id != actor.organization_id:
        raise not_found
    incident = await incidents_repository.get_incident_by_id(session, postmortem.incident_id)
    if incident is None or not actor.has_permission(READ_PERMISSION, project_id=incident.project_id):
        raise not_found
    users_service.require_permission(actor, WRITE_PERMISSION, project_id=incident.project_id)

    postmortem = await incidents_repository.lock_postmortem(session, postmortem_id)
    if postmortem.status not in repository.TRACKED_STATUSES:
        raise ConflictError(
            "This postmortem is not approved yet; add the item by editing the postmortem.",
            error_code="action_item.not_tracked",
        )
    rows = list(await repository.list_for_postmortem(session, postmortem_id))
    if not rows:
        # Not backfilled yet: bring the existing JSON items in first, or rewriting
        # the mirror below would drop them.
        if await materialize_postmortem(session, actor, postmortem, incident.project_id) is None:
            raise ConflictError(
                "This postmortem's existing action items could not be read and need repair first.",
                error_code="action_item.legacy_unreadable",
            )
        rows = list(await repository.list_for_postmortem(session, postmortem_id))

    owner_label = (data.owner_label or "").strip() or None
    if data.owner_user_id is not None:
        await _require_assignable(session, actor.organization_id, data.owner_user_id, incident.project_id)
    row = await repository.insert_item(
        session,
        organization_id=actor.organization_id,
        project_id=incident.project_id,
        incident_id=incident.id,
        postmortem_id=postmortem_id,
        position=max((existing.position for existing in rows), default=-1) + 1,
        origin="manual",
        created_by=actor.audit_tag,
        description=data.description,
        status="open",
        owner_user_id=data.owner_user_id,
        owner_label=owner_label,
        due_date=data.due_date,
        external_ticket_url=data.external_ticket_url,
        completed_at=None,
        cancelled_reason=None,
    )
    created = {
        field: {"from": None, "to": _json_safe(getattr(row, field))}
        for field in (*_EDITABLE_FIELDS, "status")
        if getattr(row, field) is not None
    }
    await record_change(session, actor, row, "created", created)
    await _refresh_mirror(session, postmortem_id)
    return (await _views(session, actor, [row], tracked=True))[0]


async def materialize_postmortem(
    session: AsyncSession,
    actor: Identity,
    postmortem_row: Any,
    project_id: uuid.UUID,
    *,
    origin: str | None = None,
) -> int | None:
    """Create rows for a postmortem that has none, without modifying the
    postmortem itself. Returns the number created, or None if its JSON cannot be
    read faithfully (nothing is created then). Callers hold the postmortem lock.
    """
    items = parse_json_items(postmortem_row.action_items)
    if items is None:
        return None
    # Stored ids can only refer to rows, and there are none here.
    stored = await sync_draft_items(
        session,
        actor,
        postmortem_row,
        items,
        project_id=project_id,
        origin=origin or origin_for(postmortem_row.generated_by),
        validate=False,
    )
    return sum(1 for element in stored if "id" in element)


# --------------------------------------------------------------------------
# lifecycle
# --------------------------------------------------------------------------


async def count_open_items_owned_by(
    session: AsyncSession, user_id: uuid.UUID, organization_id: uuid.UUID
) -> int:
    return await repository.count_open_owned_by(session, user_id, organization_id)


async def unassign_departed_owner(
    session: AsyncSession, actor: Identity, user_id: uuid.UUID
) -> int:
    """User-data deletion: remove a departing person from unfinished items.
    Finished items keep the (anonymized) reference as history. The caller
    (`core.privacy`) has already authorized this.
    """
    rows = await repository.list_open_owned_by(session, user_id, actor.organization_id)
    for row in rows:
        await incidents_repository.lock_postmortem(session, row.postmortem_id)
        changes = _diff(row, {"owner_user_id": None})
        row = await repository.update_item(session, row, owner_user_id=None, version=row.version + 1)
        await record_change(session, actor, row, "updated", changes)
        postmortem = await incidents_repository.get_postmortem_by_id(session, row.postmortem_id)
        if postmortem is not None and postmortem.status in repository.TRACKED_STATUSES:
            await _refresh_mirror(session, row.postmortem_id)
        else:
            await _drop_owner_from_draft_json(session, postmortem, user_id)
    return len(rows)


async def _drop_owner_from_draft_json(session: AsyncSession, postmortem: Any, user_id: uuid.UUID) -> None:
    """A draft's JSON is authoritative; leaving the id there would reassign it on approval."""
    if postmortem is None or not isinstance(postmortem.action_items, list):
        return
    cleaned = [
        {k: v for k, v in element.items() if not (k == "owner_user_id" and v == str(user_id))}
        if isinstance(element, dict)
        else element
        for element in postmortem.action_items
    ]
    # `owner_user_id: null` must be explicit, or the row would be left as it is.
    cleaned = [
        {**element, "owner_user_id": None}
        if isinstance(element, dict) and element != original
        else element
        for element, original in zip(cleaned, postmortem.action_items, strict=True)
    ]
    await incidents_repository.update_postmortem(session, postmortem.id, action_items=cleaned)
