"""Read-only preflight: what the project-access rules affect in existing data.

Owned by: core/access; used by `scripts/access_preflight.py`.

READ-ONLY BY CONSTRUCTION. Every organization is inspected in a transaction
that is first marked `READ ONLY` (PostgreSQL refuses any write in it) and is
always rolled back. The tenant context is set, so row-level security applies.

The report holds identifiers and counts only -- no names, e-mail addresses,
titles or content.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import set_tenant_context

SessionScope = Callable[[], AbstractAsyncContextManager[AsyncSession]]

#: key -> (what it means, query). `:org` is the organization being inspected.
CHECKS: dict[str, tuple[str, str]] = {
    "memberships_granting_nothing": (
        "Project memberships whose role has no permissions. These were IGNORED (the person kept "
        "their organization-wide rights); they now deny everything on that project.",
        """
        SELECT pm.user_id, pm.project_id
        FROM project_memberships pm JOIN projects p ON p.id = pm.project_id
        WHERE p.organization_id = :org
        GROUP BY pm.user_id, pm.project_id
        HAVING count(*) FILTER (WHERE EXISTS (
            SELECT 1 FROM role_permissions rp WHERE rp.role_id = pm.role_id)) = 0
        """,
    ),
    "overrides_removing_incident_access": (
        "People with organization-wide incident:read whose membership of a project does not grant "
        "it: they lose that project's incident information.",
        """
        SELECT pm.user_id, pm.project_id
        FROM project_memberships pm JOIN projects p ON p.id = pm.project_id
        WHERE p.organization_id = :org
          AND EXISTS (SELECT 1 FROM user_roles ur JOIN role_permissions rp ON rp.role_id = ur.role_id
                      JOIN permissions x ON x.id = rp.permission_id
                      WHERE ur.user_id = pm.user_id AND ur.organization_id = :org
                        AND x.code = 'incident:read')
        GROUP BY pm.user_id, pm.project_id
        HAVING count(*) FILTER (WHERE EXISTS (
            SELECT 1 FROM role_permissions rp JOIN permissions x ON x.id = rp.permission_id
            WHERE rp.role_id = pm.role_id AND x.code = 'incident:read')) = 0
        """,
    ),
    "members_without_any_incident_access": (
        "Members holding incident:read nowhere: they get no incident information from any path, "
        "including search and Ask.",
        """
        SELECT DISTINCT ur.user_id
        FROM user_roles ur
        WHERE ur.organization_id = :org
          AND NOT EXISTS (
            SELECT 1 FROM user_roles u2 JOIN role_permissions rp ON rp.role_id = u2.role_id
            JOIN permissions x ON x.id = rp.permission_id
            WHERE u2.user_id = ur.user_id AND u2.organization_id = :org AND x.code = 'incident:read')
          AND NOT EXISTS (
            SELECT 1 FROM project_memberships pm JOIN projects p ON p.id = pm.project_id
            JOIN role_permissions rp ON rp.role_id = pm.role_id
            JOIN permissions x ON x.id = rp.permission_id
            WHERE pm.user_id = ur.user_id AND p.organization_id = :org AND x.code = 'incident:read')
        """,
    ),
    "members_whose_roles_grant_nothing": (
        "Members none of whose roles (organization or project) has any permission. They did not "
        "receive knowledge:read, so under retrieval enforcement they see no knowledge at all.",
        """
        SELECT DISTINCT ur.user_id
        FROM user_roles ur
        WHERE ur.organization_id = :org
          AND NOT EXISTS (
            SELECT 1 FROM user_roles u2 JOIN role_permissions rp ON rp.role_id = u2.role_id
            WHERE u2.user_id = ur.user_id AND u2.organization_id = :org)
          AND NOT EXISTS (
            SELECT 1 FROM project_memberships pm JOIN projects p ON p.id = pm.project_id
            JOIN role_permissions rp ON rp.role_id = pm.role_id
            WHERE pm.user_id = ur.user_id AND p.organization_id = :org)
        """,
    ),
    "project_only_incident_readers": (
        "People with incident:read only through project memberships: the incident list now shows "
        "them those projects (it previously refused them).",
        """
        SELECT DISTINCT pm.user_id, pm.project_id
        FROM project_memberships pm JOIN projects p ON p.id = pm.project_id
        JOIN role_permissions rp ON rp.role_id = pm.role_id
        JOIN permissions x ON x.id = rp.permission_id AND x.code = 'incident:read'
        WHERE p.organization_id = :org
          AND NOT EXISTS (
            SELECT 1 FROM user_roles ur JOIN role_permissions r2 ON r2.role_id = ur.role_id
            JOIN permissions x2 ON x2.id = r2.permission_id
            WHERE ur.user_id = pm.user_id AND ur.organization_id = :org AND x2.code = 'incident:read')
        """,
    ),
    "incidents_in_foreign_projects": (
        "Incidents pointing at a project outside their organization. Needs manual repair.",
        """
        SELECT i.id AS incident_id, i.project_id FROM incidents i
        WHERE i.organization_id = :org
          AND i.project_id NOT IN (SELECT id FROM projects WHERE organization_id = :org)
        """,
    ),
    "documents_in_foreign_projects": (
        "Documents pointing at a project outside their organization. Needs manual repair.",
        """
        SELECT d.id AS document_id, d.project_id FROM documents d
        WHERE d.organization_id = :org
          AND d.project_id NOT IN (SELECT id FROM projects WHERE organization_id = :org)
        """,
    ),
    "connectors_in_foreign_projects": (
        "Connectors pointing at a project outside their organization. Needs manual repair.",
        """
        SELECT c.id AS connector_id, c.project_id FROM connector_configs c
        WHERE c.organization_id = :org AND c.project_id IS NOT NULL
          AND c.project_id NOT IN (SELECT id FROM projects WHERE organization_id = :org)
        """,
    ),
    "incident_documents_hidden_as_unattributable": (
        "Current internal or incident-linked documents whose incident cannot be found. Search now "
        "hides them from everyone.",
        """
        SELECT d.id AS document_id, d.source FROM documents d
        WHERE d.organization_id = :org AND d.deleted_at IS NULL AND d.superseded_at IS NULL AND (
          (d.source = 'incidents' AND NOT EXISTS (
             SELECT 1 FROM incidents i WHERE i.organization_id = :org AND i.id::text = d.external_id))
          OR (d.source = 'runbooks' AND NOT EXISTS (
             SELECT 1 FROM postmortems p WHERE p.organization_id = :org AND p.id::text = d.external_id))
          OR EXISTS (SELECT 1 FROM document_metadata m WHERE m.document_id = d.id
                     AND m.key = 'source_incident_id' AND NOT EXISTS (
             SELECT 1 FROM incidents i WHERE i.organization_id = :org AND i.id::text = m.value)))
        """,
    ),
    "incident_documents_in_the_wrong_project": (
        "Current documents indexed under a project other than their incident's. Search authorizes "
        "them by the incident; re-attribution is phase P5.",
        """
        SELECT d.id AS document_id, d.project_id, i.project_id AS incident_project_id
        FROM documents d
        JOIN incidents i ON i.organization_id = :org AND (
          (d.source = 'incidents' AND i.id::text = d.external_id)
          OR (d.source = 'runbooks' AND i.id IN (
                SELECT p.incident_id FROM postmortems p WHERE p.id::text = d.external_id))
          OR i.id::text IN (SELECT m.value FROM document_metadata m
                            WHERE m.document_id = d.id AND m.key = 'source_incident_id'))
        WHERE d.organization_id = :org AND d.deleted_at IS NULL AND d.superseded_at IS NULL
          AND d.project_id <> i.project_id
        """,
    ),
    "indexed_action_item_text": (
        "Current postmortem documents still containing action-item text. Removal needs a resync "
        "(phase P5).",
        """
        SELECT DISTINCT d.id AS document_id FROM documents d
        JOIN documentation_chunks c ON c.document_id = d.id
        WHERE d.organization_id = :org AND d.source = 'runbooks'
          AND d.deleted_at IS NULL AND d.superseded_at IS NULL AND c.content LIKE '%Action items:%'
        """,
    ),
    "timeline_entries_with_other_projects_evidence": (
        "Stored investigations quoting another project's incidents. The application now filters "
        "them on read and keeps them out of new postmortems; the rows are unchanged.",
        """
        SELECT DISTINCT t.id AS timeline_entry_id, t.incident_id
        FROM incident_timeline t
        JOIN incidents own ON own.id = t.incident_id
        CROSS JOIN LATERAL jsonb_array_elements(
          CASE WHEN jsonb_typeof(t.event_data -> 'evidence') = 'array'
               THEN t.event_data -> 'evidence' ELSE '[]'::jsonb END) e
        JOIN incidents other ON other.organization_id = :org AND (
             other.id::text = e -> 'metadata' ->> 'incident_id'
          OR other.id::text = e -> 'metadata' ->> 'source_incident_id'
          OR other.id IN (SELECT p.incident_id FROM postmortems p
                          WHERE 'postmortem:' || p.id::text = e ->> 'reference'))
        WHERE t.organization_id = :org AND t.event_type = 'investigation'
          AND other.project_id <> own.project_id
        """,
    ),
    "postmortems_to_review_for_other_projects_content": (
        "Postmortems of incidents whose stored investigations quoted another project. Their root "
        "cause may restate it; a person must check. Nothing is rewritten automatically.",
        """
        SELECT DISTINCT pm.id AS postmortem_id, pm.incident_id
        FROM postmortems pm
        JOIN incidents own ON own.id = pm.incident_id
        JOIN incident_timeline t ON t.incident_id = own.id AND t.event_type = 'investigation'
        CROSS JOIN LATERAL jsonb_array_elements(
          CASE WHEN jsonb_typeof(t.event_data -> 'evidence') = 'array'
               THEN t.event_data -> 'evidence' ELSE '[]'::jsonb END) e
        JOIN incidents other ON other.organization_id = :org AND (
             other.id::text = e -> 'metadata' ->> 'incident_id'
          OR other.id::text = e -> 'metadata' ->> 'source_incident_id'
          OR other.id IN (SELECT p.incident_id FROM postmortems p
                          WHERE 'postmortem:' || p.id::text = e ->> 'reference'))
        WHERE pm.organization_id = :org AND other.project_id <> own.project_id
        """,
    ),
    "incidents_with_several_postmortems": (
        "More than one postmortem for an incident.",
        """
        SELECT incident_id, count(*) AS postmortems FROM postmortems
        WHERE organization_id = :org GROUP BY incident_id HAVING count(*) > 1
        """,
    ),
    "connector_sources_spanning_projects": (
        "Several active connectors of one source in different projects can move documents between "
        "them (phase P4).",
        """
        SELECT source, count(*) AS connectors FROM connector_configs
        WHERE organization_id = :org AND status <> 'disconnected'
        GROUP BY source
        HAVING count(DISTINCT coalesce(project_id::text, '')) > 1
        """,
    ),
    "missing_internal_connectors": (
        "Internal connectors not registered, so incidents or postmortems are not indexed (P4).",
        """
        SELECT s.source FROM (VALUES ('incidents'), ('runbooks')) AS s(source)
        WHERE NOT EXISTS (SELECT 1 FROM connector_configs c
                          WHERE c.organization_id = :org AND c.source = s.source
                            AND c.status <> 'disconnected')
        """,
    ),
}


def _json_safe(value):
    return str(value) if isinstance(value, uuid.UUID) else value


async def inspect_organization(
    session_scope: SessionScope, organization_id: uuid.UUID
) -> dict[str, list[dict]]:
    """Every check for one organization, in one read-only transaction."""
    async with session_scope() as session:
        try:
            await session.execute(text("SET TRANSACTION READ ONLY"))
            await set_tenant_context(session, organization_id)
            report: dict[str, list[dict]] = {}
            for key, (_meaning, query) in CHECKS.items():
                result = await session.execute(text(query), {"org": organization_id})
                report[key] = [
                    {name: _json_safe(value) for name, value in row.items()}
                    for row in result.mappings().all()
                ]
            return report
        finally:
            await session.rollback()
