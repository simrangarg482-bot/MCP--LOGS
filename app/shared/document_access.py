"""What a stored document requires of its reader.

Owned by: shared/, because ingestion (stamps it), core (publishes, disconnects)
and retrieval (enforces it) all need the same values and may not import one
another.

`documents.acl_permission_code` holds one of these, checked against the
reader's permissions ON `documents.project_id`:
"""

from __future__ import annotations

#: Incidents, postmortems, and documents written about an incident.
INCIDENT_READ = "incident:read"
#: Everything else: external connectors and published, unlinked documents.
KNOWLEDGE_READ = "knowledge:read"
#: Ownership or project cannot be established, or the owning connector was
#: disconnected. Not an assignable permission, so nobody matches it.
QUARANTINED = "system:quarantined"

#: Codes that do not restrict search until project enforcement is switched on
#: (`retrieval_access_enforcement`). Before they were stamped, these documents
#: carried no code at all. QUARANTINED is deliberately not here.
OPEN_UNTIL_ENFORCED: frozenset[str] = frozenset({INCIDENT_READ, KNOWLEDGE_READ})

#: Sources whose records are this application's own and carry their project.
INTERNAL_SOURCES: frozenset[str] = frozenset({"incidents", "runbooks"})


def required_permission(source: str, *, linked_to_incident: bool = False) -> str:
    """The code a document of `source` requires when it can be attributed."""
    if source in INTERNAL_SOURCES or linked_to_incident:
        return INCIDENT_READ
    return KNOWLEDGE_READ
