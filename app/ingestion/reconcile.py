"""Reconcile existing documents with the access rules (phase P5 of
docs/permission-faithful-retrieval-plan.md). Used by
`scripts/reconcile_document_access.py`; nothing in the request or worker path
imports this module.

For every current document it decides what `(project, required permission,
owning connector)` should be, from live records -- never from the stored values
alone -- and, when applying, rewrites the document and its chunks. A document
whose owner or project cannot be established is QUARANTINED: nobody can
retrieve or open it.

Safety properties:

* Dry run unless `apply=True`; the dry run executes in READ ONLY transactions.
* Never deletes a `documents` row, never re-embeds, never changes content.
* Quarantine is reversible: a later run (or the owning connector's next full
  sync) restores a document once it can be attributed.
* Tenant-scoped: one organization per transaction, under its RLS context.
* Resumable and idempotent: work is read in batches by document id, each batch
  commits on its own, and a document that is already right is not touched.
* Safe beside live ingestion: rows being reconciled are locked.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models.core_models import Incident, Postmortem
from app.database.models.ingestion_models import Document, DocumentMetadata
from app.database.models.tenancy_models import ConnectorConfig, Project
from app.database.session import set_tenant_context
from app.ingestion.connectors.runbooks import RunbooksConnector
from app.ingestion.lifecycle import CHUNK_TABLES, SessionScope
from app.ingestion.processors.pipeline import process_document
from app.retrieval import service as retrieval_service
from app.shared.document_access import INTERNAL_SOURCES, QUARANTINED, required_permission

_ACTION_ITEMS_SECTION = re.compile(r"(^|\n)Action items:(\n|$)")

#: category -> what it means. Categories starting `quarantine:` hide the document.
CATEGORIES: dict[str, str] = {
    "correct": "Already attributed correctly.",
    "internal_attributed": "Incident or postmortem document: set to the incident's project and "
    "incident:read.",
    "linked_attributed": "Document written about an incident: set to the incident's project and "
    "incident:read.",
    "manual_attributed": "Published document: keeps its project, requires knowledge:read.",
    "external_attributed": "Connector content: set to its connector's project and knowledge:read.",
    "chunks_out_of_step": "The document is right but its search chunks are not; chunks corrected.",
    "proposal_unchanged": "Unpublished proposal: not searchable; gets its permission when published.",
    "quarantine:incident_missing": "The incident it comes from or is about cannot be found.",
    "quarantine:postmortem_missing": "The postmortem it comes from cannot be found or is not approved.",
    "quarantine:conflicting_incident_reference": "Its stored incident reference disagrees with its "
    "source record.",
    "quarantine:tombstoned": "Its metadata was removed by version retention, so it cannot be checked.",
    "quarantine:no_connector": "No connector of its source exists, so no project can be established.",
    "quarantine:owner_disconnected": "Its connector (or every connector of its source) is disconnected.",
    "quarantine:ambiguous_connectors": "Several connectors of its source file under different "
    "projects. Resolve with --assign source=<connector id>, or by a full resync.",
    "quarantine:foreign_project": "It names a project outside its organization.",
    "quarantine:stale_action_items": "Still contains action-item text that is no longer indexed. A "
    "full resync of the runbooks connector replaces it (--resync-runbooks).",
}


@dataclass(frozen=True)
class Decision:
    category: str
    project_id: uuid.UUID
    acl: str | None
    connector_id: uuid.UUID | None


@dataclass
class OrganizationReport:
    organization_id: uuid.UUID
    counts: Counter = field(default_factory=Counter)
    #: category -> document ids, for everything except `correct`
    documents: dict[str, list[str]] = field(default_factory=dict)
    #: documents rewritten, or in a dry run, documents that would be
    changed: int = 0

    def record(self, document_id: uuid.UUID, category: str) -> None:
        self.counts[category] += 1
        if category != "correct":
            self.documents.setdefault(category, []).append(str(document_id))


@dataclass
class _Context:
    """Live records one batch is judged against."""

    projects: set[uuid.UUID]
    default_project: uuid.UUID | None
    connectors: list
    incident_projects: dict[str, uuid.UUID]
    postmortems: dict[str, tuple[str, uuid.UUID]]  # id -> (status, incident id)
    metadata: dict[uuid.UUID, dict[str, str]]
    chunk_text: dict[uuid.UUID, list[str]]
    out_of_step: set[uuid.UUID]
    current_runbook_hashes: dict[str, str]


def _parse(value: str | None) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


async def _load_context(
    session: AsyncSession, organization_id: uuid.UUID, rows: list[Document]
) -> _Context:
    ids = [row.id for row in rows]
    projects = (
        await session.execute(select(Project).where(Project.organization_id == organization_id))
    ).scalars().all()
    connectors = (
        await session.execute(
            select(ConnectorConfig)
            .where(ConnectorConfig.organization_id == organization_id)
            .order_by(ConnectorConfig.created_at, ConnectorConfig.id)
        )
    ).scalars().all()
    metadata: dict[uuid.UUID, dict[str, str]] = {}
    for document_id, key, value in (
        await session.execute(
            select(DocumentMetadata.document_id, DocumentMetadata.key, DocumentMetadata.value).where(
                DocumentMetadata.document_id.in_(ids),
                DocumentMetadata.key.in_(("incident_id", "source_incident_id")),
            )
        )
    ).all():
        metadata.setdefault(document_id, {})[key] = value

    postmortem_ids = [p for row in rows if row.source == "runbooks" if (p := _parse(row.external_id))]
    postmortem_rows = (
        await session.execute(
            select(Postmortem).where(
                Postmortem.organization_id == organization_id, Postmortem.id.in_(postmortem_ids)
            )
        )
    ).scalars().all()
    incident_ids = {p.incident_id for p in postmortem_rows}
    for row in rows:
        values = metadata.get(row.id, {})
        for candidate in (
            row.external_id if row.source == "incidents" else None,
            values.get("incident_id"),
            values.get("source_incident_id"),
        ):
            if candidate is not None and (parsed := _parse(candidate)):
                incident_ids.add(parsed)
    incident_projects = {
        str(incident_id): project_id
        for incident_id, project_id in (
            await session.execute(
                select(Incident.id, Incident.project_id).where(
                    Incident.organization_id == organization_id, Incident.id.in_(incident_ids)
                )
            )
        ).all()
    }

    runbooks = RunbooksConnector()
    current_hashes = {
        str(p.id): process_document(
            runbooks.normalize(
                {
                    "id": p.id, "incident_id": p.incident_id, "root_cause": p.root_cause,
                    "status": p.status, "generated_by": p.generated_by,
                }
            )
        ).content_hash
        for p in postmortem_rows
    }

    chunk_text: dict[uuid.UUID, list[str]] = {}
    out_of_step: set[uuid.UUID] = set()
    by_id = {row.id: row for row in rows}
    for table in CHUNK_TABLES:  # fixed whitelist, never user input
        result = await session.execute(
            text(
                f"SELECT document_id, project_id, acl_permission_code, content FROM {table} "  # noqa: S608
                "WHERE organization_id = :org AND document_id = ANY(:ids)"
            ),
            {"org": organization_id, "ids": ids},
        )
        for document_id, project_id, acl, content in result.all():
            if by_id[document_id].source == "runbooks":
                chunk_text.setdefault(document_id, []).append(content)
            document = by_id[document_id]
            if (project_id, acl) != (document.project_id, document.acl_permission_code):
                out_of_step.add(document_id)

    return _Context(
        projects={p.id for p in projects},
        default_project=next((p.id for p in projects if p.is_default), None),
        connectors=list(connectors),
        incident_projects=incident_projects,
        postmortems={str(p.id): (p.status, p.incident_id) for p in postmortem_rows},
        metadata=metadata,
        chunk_text=chunk_text,
        out_of_step=out_of_step,
        current_runbook_hashes=current_hashes,
    )


def classify(row, context: _Context, assignments: Mapping[str, uuid.UUID]) -> Decision:
    """What this document's access should be. Pure."""

    def quarantine(reason: str) -> Decision:
        return Decision(f"quarantine:{reason}", row.project_id, QUARANTINED, row.connector_config_id)

    def decided(category: str, project_id, acl, connector_id) -> Decision:
        unchanged = (project_id, acl, connector_id) == (
            row.project_id, row.acl_permission_code, row.connector_config_id,
        )
        if unchanged:
            category = "chunks_out_of_step" if row.id in context.out_of_step else "correct"
        return Decision(category, project_id, acl, connector_id)

    if row.tombstoned_at is not None:
        return quarantine("tombstoned")
    values = context.metadata.get(row.id, {})

    # Connector that owns an internal document, if it is unambiguous.
    def internal_owner() -> uuid.UUID | None:
        live = [c for c in context.connectors if c.source == row.source and c.status != "disconnected"]
        if any(c.id == row.connector_config_id for c in live):
            return row.connector_config_id
        return live[0].id if live else None

    if row.source in INTERNAL_SOURCES:
        if row.source == "incidents":
            incident = row.external_id
        else:
            postmortem = context.postmortems.get(row.external_id)
            if postmortem is None or postmortem[0] not in ("approved", "published"):
                return quarantine("postmortem_missing")
            incident = str(postmortem[1])
        if values.get("incident_id") not in (None, incident):
            return quarantine("conflicting_incident_reference")
        project = context.incident_projects.get(incident)
        if project is None:
            return quarantine("incident_missing")
        if project not in context.projects:
            return quarantine("foreign_project")
        owner = internal_owner()
        # The record decides the project, so no connector is needed -- unless an
        # administrator disconnected the source, which hides its documents.
        if owner is None and any(c.source == row.source for c in context.connectors):
            return quarantine("owner_disconnected")
        if row.source == "runbooks" and row.content_hash != context.current_runbook_hashes.get(
            row.external_id
        ):
            if any(_ACTION_ITEMS_SECTION.search(c) for c in context.chunk_text.get(row.id, [])):
                return quarantine("stale_action_items")
        return decided("internal_attributed", project, required_permission(row.source), owner)

    linked = values.get("source_incident_id")
    if linked is not None:
        project = context.incident_projects.get(linked)
        if project is None:
            return quarantine("incident_missing")
        if project not in context.projects:
            return quarantine("foreign_project")
        acl = required_permission(row.source, linked_to_incident=True)
        if row.status != "published":
            # Only its project matters until it is published.
            return decided("linked_attributed", project, row.acl_permission_code, None)
        return decided("linked_attributed", project, acl, None)

    if row.source == "manual":
        if row.project_id not in context.projects:
            return quarantine("foreign_project")
        if row.status != "published":
            return Decision("proposal_unchanged", row.project_id, row.acl_permission_code, None)
        return decided("manual_attributed", row.project_id, required_permission(row.source), None)

    # External connector content.
    same_source = [c for c in context.connectors if c.source == row.source]
    if not same_source:
        return quarantine("no_connector")
    live = [c for c in same_source if c.status != "disconnected"]

    def filed_under(connector) -> uuid.UUID | None:
        return connector.project_id or context.default_project

    owner = None
    if row.source in assignments:
        owner = next((c for c in live if c.id == assignments[row.source]), None)
    if owner is None and row.connector_config_id is not None:
        owner = next((c for c in live if c.id == row.connector_config_id), None)
        if owner is None:
            return quarantine("owner_disconnected")
    if owner is None:
        if not live:
            return quarantine("owner_disconnected")
        # Disconnected connectors count: an old row may be theirs.
        if len({filed_under(c) for c in same_source}) != 1:
            return quarantine("ambiguous_connectors")
        owner = live[0]
    project = filed_under(owner)
    if project not in context.projects:
        return quarantine("foreign_project")
    return decided("external_attributed", project, required_permission(row.source), owner.id)


_CURRENT = (
    Document.deleted_at.is_(None),
    Document.superseded_at.is_(None),
)


async def reconcile_organization(
    session_scope: SessionScope,
    organization_id: uuid.UUID,
    *,
    apply: bool,
    batch_size: int = 200,
    assignments: Mapping[str, uuid.UUID] | None = None,
) -> OrganizationReport:
    """Classify (and with `apply`, correct) every current document of one
    organization.
    """
    report = OrganizationReport(organization_id)
    assignments = dict(assignments or {})
    after: uuid.UUID | None = None
    while True:
        async with session_scope() as session:
            if not apply:
                await session.execute(text("SET TRANSACTION READ ONLY"))
            await set_tenant_context(session, organization_id)
            stmt = (
                select(Document)
                .where(Document.organization_id == organization_id, *_CURRENT)
                .order_by(Document.id)
                .limit(batch_size)
            )
            if after is not None:
                stmt = stmt.where(Document.id > after)
            if apply:
                stmt = stmt.with_for_update()
            rows = list((await session.execute(stmt)).scalars().all())
            if not rows:
                if not apply:
                    await session.rollback()
                return report
            context = await _load_context(session, organization_id, rows)
            for row in rows:
                decision = classify(row, context, assignments)
                report.record(row.id, decision.category)
                if decision.category in ("correct", "proposal_unchanged"):
                    continue
                changes = (decision.project_id, decision.acl, decision.connector_id) != (
                    row.project_id, row.acl_permission_code, row.connector_config_id,
                )
                if not changes and row.id not in context.out_of_step:
                    continue
                report.changed += 1
                if not apply:
                    continue
                project_changed = decision.project_id != row.project_id
                row.project_id = decision.project_id
                row.acl_permission_code = decision.acl
                row.connector_config_id = decision.connector_id
                await session.flush()
                await retrieval_service.set_document_access(
                    session,
                    [row.id],
                    acl_permission_code=decision.acl,
                    # A quarantined document may name a project it must not be
                    # rewritten with; otherwise chunks follow the document.
                    project_id=(
                        decision.project_id
                        if project_changed or decision.acl != QUARANTINED
                        else None
                    ),
                )
            after = rows[-1].id
            if not apply:
                await session.rollback()


# --- verification ----------------------------------------------------------------

_CHUNK_UNION = " UNION ALL ".join(
    f"SELECT document_id, project_id, acl_permission_code FROM {table} WHERE organization_id = :org"
    for table in CHUNK_TABLES
)

#: Each query counts violations; every count must be zero before enforcement.
VERIFICATION: dict[str, str] = {
    "current_published_documents_without_a_permission": """
        SELECT count(*) FROM documents d WHERE d.organization_id = :org AND d.status = 'published'
          AND d.deleted_at IS NULL AND d.superseded_at IS NULL AND d.acl_permission_code IS NULL
    """,
    "chunks_out_of_step_with_their_document": f"""
        SELECT count(*) FROM ({_CHUNK_UNION}) c JOIN documents d ON d.id = c.document_id
        WHERE d.organization_id = :org AND d.deleted_at IS NULL AND d.superseded_at IS NULL
          AND (c.project_id <> d.project_id
               OR c.acl_permission_code IS DISTINCT FROM d.acl_permission_code)
          AND d.acl_permission_code IS DISTINCT FROM '{QUARANTINED}'
        """,
    "quarantined_documents_with_a_retrievable_chunk": f"""
        SELECT count(*) FROM ({_CHUNK_UNION}) c JOIN documents d ON d.id = c.document_id
        WHERE d.organization_id = :org AND d.acl_permission_code = '{QUARANTINED}'
          AND d.deleted_at IS NULL AND d.superseded_at IS NULL
          AND c.acl_permission_code IS DISTINCT FROM '{QUARANTINED}'
    """,
    "incident_documents_outside_their_incidents_project": """
        SELECT count(*) FROM documents d
        JOIN incidents i ON i.organization_id = :org AND (
             (d.source = 'incidents' AND i.id::text = d.external_id)
          OR (d.source = 'runbooks' AND i.id IN
                (SELECT p.incident_id FROM postmortems p WHERE p.id::text = d.external_id))
          OR i.id::text IN (SELECT m.value FROM document_metadata m
                            WHERE m.document_id = d.id AND m.key = 'source_incident_id'))
        WHERE d.organization_id = :org AND d.deleted_at IS NULL AND d.superseded_at IS NULL
          AND d.acl_permission_code IS DISTINCT FROM 'system:quarantined'
          AND (d.project_id <> i.project_id
               OR (d.status = 'published' AND d.acl_permission_code IS DISTINCT FROM 'incident:read'))
    """,
}


async def verify_organization(
    session_scope: SessionScope, organization_id: uuid.UUID
) -> dict[str, int]:
    """Violation counts, read-only."""
    async with session_scope() as session:
        await session.execute(text("SET TRANSACTION READ ONLY"))
        await set_tenant_context(session, organization_id)
        results = {
            name: int((await session.execute(text(query), {"org": organization_id})).scalar_one())
            for name, query in VERIFICATION.items()
        }
        await session.rollback()
        return results
