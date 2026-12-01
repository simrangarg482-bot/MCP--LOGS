"""Which existing postmortems may quote material from outside their incident's
project (phase P8 of docs/permission-faithful-retrieval-plan.md). Used by
`scripts/report_cross_project_evidence.py`.

Read-only, and for people to act on: stored text is never rewritten. A
postmortem is listed when an investigation saved on its incident before the
postmortem was created holds an evidence item that belongs to another project,
or whose project cannot be established. Listing it does not prove the text
quotes that item. Only identifiers and counts are reported, never content.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.incidents import evidence_access, repository
from app.core.knowledge import repository as knowledge_repository
from app.database.models.core_models import Postmortem


def _as_uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


async def _projects_of(
    session: AsyncSession, organization_id: uuid.UUID, item: Mapping[str, Any]
) -> set[uuid.UUID] | None:
    """Every project one saved item belongs to, or None if that cannot be told."""
    projects: set[uuid.UUID] = set()
    if (stamped := _as_uuid(item.get("project_id"))) is not None:
        projects.add(stamped)

    found = evidence_access.references_of(item)
    postmortems = await repository.list_postmortem_incident_ids(
        session, organization_id, set(found.postmortem_ids)
    )
    incident_ids = set(found.incident_ids) | set(postmortems.values())
    known = dict(await repository.list_incident_project_ids(session, organization_id, incident_ids))
    if found.unresolvable or len(postmortems) != len(found.postmortem_ids) or set(known) != incident_ids:
        return None
    projects |= set(known.values())

    documents = []
    if (document_id := _as_uuid(item.get("document_id"))) is not None:
        row = await knowledge_repository.get_document_by_id(session, document_id)
        if row is None or row.organization_id != organization_id:
            return None
        documents = [row]
    elif not found.is_incident_derived and item.get("reference"):
        documents = await knowledge_repository.find_documents_by_reference(
            session, organization_id, str(item["reference"])
        )
    for row in documents:
        if row.acl_permission_code not in ("incident:read", "knowledge:read"):
            return None  # not reconciled: its project is not established
        projects.add(row.project_id)
    return projects or None


async def cross_project_postmortems(
    session: AsyncSession, organization_id: uuid.UUID
) -> list[dict[str, Any]]:
    """One entry per postmortem that needs a human look."""
    postmortems = (
        await session.execute(
            select(Postmortem)
            .where(Postmortem.organization_id == organization_id)
            .order_by(Postmortem.created_at, Postmortem.id)
        )
    ).scalars().all()

    report: list[dict[str, Any]] = []
    for postmortem in postmortems:
        incident = await repository.get_incident_by_id(session, postmortem.incident_id)
        if incident is None:
            continue
        other = unknown = 0
        for entry in await repository.list_timeline_entries(session, incident.id):
            if entry.event_type != "investigation" or entry.occurred_at > postmortem.created_at:
                continue
            for item in entry.event_data.get("evidence") or []:
                projects = await _projects_of(session, organization_id, item)
                if projects is None:
                    unknown += 1
                elif projects - {incident.project_id}:
                    other += 1
        if other or unknown:
            report.append(
                {
                    "postmortem_id": str(postmortem.id),
                    "incident_id": str(incident.id),
                    "status": postmortem.status,
                    "generated_by": postmortem.generated_by,
                    "other_project_items": other,
                    "unverifiable_items": unknown,
                }
            )
    return report
