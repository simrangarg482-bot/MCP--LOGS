"""Who may read a document directly -- opening it, browsing, reviewing, or
meeting it as a graph node or finding evidence.

Owned by: core/knowledge. The same rules search applies, in two forms that must
agree: `can_read_document` for one row, `readable_documents_clause` for
listings.

These rules hold in every `retrieval_access_enforcement` mode: that setting
rolls out project scoping of SEARCH only.

Never readable: deleted, superseded or quarantined documents.
Incident-derived documents (incidents, postmortems, anything written about an
incident) always need `incident:read` on the LIVE incident's project; if it
cannot be found, nobody may read them.
An unpublished proposal additionally needs `knowledge:review` on its project.
A published document needs the permission it is stamped with, on its project.
A document without a trusted stamp has unreliable attribution and is hidden
until it is reconciled -- never treated as organization-wide.
"""

from __future__ import annotations

import uuid

from sqlalchemy import and_, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from app.core.access.clauses import permitted_projects_clause
from app.core.incidents import access as incident_access
from app.core.incidents import repository as incidents_repository
from app.core.knowledge import repository
from app.database.models.ingestion_models import Document
from app.shared.document_access import INCIDENT_READ, KNOWLEDGE_READ, QUARANTINED
from app.shared.schemas import Identity

REVIEW_PERMISSION = "knowledge:review"
SOURCE_INCIDENT_METADATA_KEY = "source_incident_id"
_READ_CODES = (INCIDENT_READ, KNOWLEDGE_READ)


def _as_uuid(value: str | None) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


async def _incident_allows(
    session: AsyncSession, actor: Identity, reference: str | None
) -> bool:
    incident_id = _as_uuid(reference)
    if incident_id is None:
        return False
    incident = await incidents_repository.get_incident_by_id(session, incident_id)
    return (
        incident is not None
        and incident.organization_id == actor.organization_id
        and incident_access.can_read_project(actor, incident.project_id)
    )


async def can_read_document(session: AsyncSession, actor: Identity, row) -> bool:
    """Whether `actor` may see this document row at all."""
    if (
        row is None
        or row.organization_id != actor.organization_id
        or row.deleted_at is not None
        or row.superseded_at is not None
        or row.acl_permission_code == QUARANTINED
    ):
        return False

    if row.source == "incidents":
        if not await _incident_allows(session, actor, row.external_id):
            return False
    elif row.source == "runbooks":
        postmortem_id = _as_uuid(row.external_id)
        postmortem = (
            await incidents_repository.get_postmortem_by_id(session, postmortem_id)
            if postmortem_id is not None
            else None
        )
        if postmortem is None or not await _incident_allows(
            session, actor, str(postmortem.incident_id)
        ):
            return False
    linked = await repository.get_metadata_value(session, row.id, SOURCE_INCIDENT_METADATA_KEY)
    if linked is not None and not await _incident_allows(session, actor, linked):
        return False

    if row.status != "published":
        return actor.has_permission(REVIEW_PERMISSION, project_id=row.project_id)
    return row.acl_permission_code in _READ_CODES and actor.has_permission(
        row.acl_permission_code, project_id=row.project_id
    )


def _present(actor: Identity) -> ColumnElement[bool]:
    return and_(
        Document.deleted_at.is_(None),
        Document.superseded_at.is_(None),
        Document.acl_permission_code.is_distinct_from(QUARANTINED),
        # Its own FROM: never correlated with an outer `documents` query.
        Document.id.not_in(incident_access.hidden_incident_documents(actor).correlate(None)),
    )


def published_documents_clause(actor: Identity) -> ColumnElement[bool]:
    """Published documents `actor` may read."""
    return and_(
        _present(actor),
        or_(
            *(
                and_(
                    Document.acl_permission_code == code,
                    permitted_projects_clause(Document.project_id, actor, code),
                )
                for code in _READ_CODES
            )
        ),
    )


def proposals_clause(actor: Identity) -> ColumnElement[bool]:
    """Unpublished proposals `actor` may review."""
    return and_(
        _present(actor),
        permitted_projects_clause(Document.project_id, actor, REVIEW_PERMISSION),
    )
