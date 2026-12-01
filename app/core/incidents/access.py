"""Who may see information derived from an incident.

Owned by: core/incidents. One rule, the one `get_incident` applies:
`incident:read` on the incident's project, honouring membership overrides
(`Identity.has_permission`).

Search results are authorized by the LIVE incident, never by the project stored
on the indexed document or chunk: indexed attribution can be stale or wrong.
An incident-derived document whose incident cannot be found in the actor's
organization is hidden from everyone.

Which documents are incident-derived:

* source `incidents`  -- `external_id` is the incident id;
* source `runbooks`   -- `external_id` is a postmortem id;
* any document with a `source_incident_id` metadata entry (proposals).

Not covered here: general content (code, chat, tickets, wiki) carries no
incident and is not restricted by this rule.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Select, Text, and_, cast, false, or_, select, true
from sqlalchemy.sql.elements import ColumnElement

from app.database.models.core_models import Incident, Postmortem
from app.database.models.ingestion_models import Document, DocumentMetadata
from app.shared.schemas import Identity

INCIDENT_READ_PERMISSION = "incident:read"
_SOURCE_INCIDENT_METADATA_KEY = "source_incident_id"


def can_read_project(actor: Identity, project_id: uuid.UUID) -> bool:
    return actor.has_permission(INCIDENT_READ_PERMISSION, project_id=project_id)


def can_read_postmortem(actor: Identity, status: str, project_id: uuid.UUID) -> bool:
    """Draft and in-review postmortems: their authors and approvers. Approved or
    published ones: those, or anyone who can read the incident.
    """
    may_author = actor.has_permission(
        "postmortem:write", project_id=project_id
    ) or actor.has_permission("postmortem:approve", project_id=project_id)
    if status not in ("approved", "published"):
        return may_author
    return may_author or can_read_project(actor, project_id)


def readable_incidents_clause(
    actor: Identity, *, only_project_id: uuid.UUID | None = None
) -> ColumnElement[bool]:
    """SQL form of "an incident of the actor's organization that they may read",
    optionally narrowed to one project. Derived from the already-resolved
    identity, so it costs no extra query.
    """
    if INCIDENT_READ_PERMISSION in actor.permissions:
        # Organization-wide, minus the projects whose override withholds it.
        denied = [p for p in actor.project_permissions if not can_read_project(actor, p)]
        permitted = Incident.project_id.not_in(denied) if denied else true()
    else:
        granted = [p for p in actor.project_permissions if can_read_project(actor, p)]
        permitted = Incident.project_id.in_(granted) if granted else false()
    clauses = [Incident.organization_id == actor.organization_id, permitted]
    if only_project_id is not None:
        clauses.append(Incident.project_id == only_project_id)
    return and_(*clauses)


def hidden_incident_documents(
    actor: Identity,
    *,
    only_project_id: uuid.UUID | None = None,
    hide_all: bool = False,
) -> Select:
    """A query for the ids of incident-derived documents that must NOT be
    returned to `actor`. Search excludes them inside its own query, before
    ranking and limits, so they influence neither results nor scores.

    `only_project_id` additionally hides other projects' incidents (used when
    the result will be stored on an incident of that project). `hide_all` hides
    every incident-derived document.
    """
    clause = (
        false() if hide_all else readable_incidents_clause(actor, only_project_id=only_project_id)
    )
    readable_incident_ids = select(cast(Incident.id, Text)).where(clause)
    readable_postmortem_ids = (
        select(cast(Postmortem.id, Text))
        .join(Incident, Incident.id == Postmortem.incident_id)
        .where(Postmortem.organization_id == actor.organization_id, clause)
    )
    linked_to_unreadable = select(DocumentMetadata.document_id).where(
        DocumentMetadata.key == _SOURCE_INCIDENT_METADATA_KEY,
        DocumentMetadata.value.not_in(readable_incident_ids),
    )
    return select(Document.id).where(
        Document.organization_id == actor.organization_id,
        or_(
            and_(
                Document.source == "incidents",
                Document.external_id.not_in(readable_incident_ids),
            ),
            and_(
                Document.source == "runbooks",
                Document.external_id.not_in(readable_postmortem_ids),
            ),
            Document.id.in_(linked_to_unreadable),
        ),
    )
