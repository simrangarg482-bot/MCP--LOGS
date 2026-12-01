"""May THIS reader see the source behind a saved evidence item?

Owned by: core/incidents. The incident rule is separate (`evidence_access`);
this module covers the documents and live connector content an item came from.
Everything is judged against live records at read time, so a revoked permission,
a moved, deleted or quarantined document takes effect on the next read.

* An item naming a document: the current version of that document must be
  readable (`core.knowledge.access`). If the item also records the project and
  permission it was gathered under, the reader needs that too.
* A live-lookup item: the recorded permission on the recorded project.
* An item saved before sources were recorded: resolved from its reference. If
  nothing can be resolved, only someone who can read every project sees it.
  Items about an incident are left to the incident rule.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import service as access_service
from app.core.incidents import evidence_access
from app.core.knowledge import access as document_access
from app.core.knowledge import repository as knowledge_repository
from app.core.tenancy import service as tenancy_service
from app.shared.document_access import INCIDENT_READ, KNOWLEDGE_READ
from app.shared.schemas import Identity

_READ_CODES = (INCIDENT_READ, KNOWLEDGE_READ)


def _as_uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


async def stamp(
    session: AsyncSession, organization_id: uuid.UUID, items: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Record on each document item the project and permission it is under now."""
    for item in items:
        document_id = _as_uuid(item.get("document_id"))
        if document_id is None:
            continue
        row = await knowledge_repository.get_document_by_id(session, document_id)
        if (
            row is not None
            and row.organization_id == organization_id
            and row.acl_permission_code in _READ_CODES
        ):
            item["project_id"] = str(row.project_id)
            item["permission_code"] = row.acl_permission_code
    return items


async def readable_items(
    session: AsyncSession,
    actor: Identity,
    items: Sequence[Mapping[str, Any]],
    *,
    only_project_id: uuid.UUID | None = None,
) -> Callable[[Mapping[str, Any]], bool]:
    """A predicate over exactly these item objects. `only_project_id` further
    requires an item to belong to that project; one whose project cannot be
    established then does not qualify.
    """
    reader = _Reader(session, actor, only_project_id)
    allowed = {id(item) for item in items if await reader.may_see(item)}
    return lambda item: id(item) in allowed


class _Reader:
    def __init__(
        self, session: AsyncSession, actor: Identity, only_project_id: uuid.UUID | None
    ) -> None:
        self.session = session
        self.actor = actor
        self.only = only_project_id
        self._projects: set[uuid.UUID] | None = None
        self._everywhere: bool | None = None

    async def may_see(self, item: Mapping[str, Any]) -> bool:
        project_value, code = item.get("project_id"), item.get("permission_code")
        stamped = project_value is not None or code is not None
        if stamped and not await self._holds_stamp(_as_uuid(project_value), code):
            return False

        if item.get("document_id") is not None:
            document_id = _as_uuid(item["document_id"])
            if document_id is None:
                return False
            row = await knowledge_repository.get_document_by_id(self.session, document_id)
            return row is not None and await self._current_is_readable(row)
        if stamped:
            return True

        if evidence_access.references_of(item).is_incident_derived:
            return True  # decided by the incident rule
        reference = str(item.get("reference") or "")
        rows = await knowledge_repository.find_documents_by_reference(
            self.session, self.actor.organization_id, reference
        ) if reference else []
        if rows:
            for row in rows:
                if not await self._current_is_readable(row):
                    return False
            return True
        return self.only is None and await self._reads_everywhere()

    async def _holds_stamp(self, project_id: uuid.UUID | None, code: object) -> bool:
        if project_id is None or code not in _READ_CODES:
            return False
        if self.only is not None and project_id != self.only:
            return False
        if self._projects is None:
            self._projects = set(
                await tenancy_service.list_organization_project_ids(
                    self.session, self.actor.organization_id
                )
            )
        return project_id in self._projects and self.actor.has_permission(
            str(code), project_id=project_id
        )

    async def _current_is_readable(self, row) -> bool:
        if row.organization_id != self.actor.organization_id:
            return False
        current = await knowledge_repository.get_current_version(
            self.session, row.organization_id, row.source, row.external_id
        )
        if current is None or not await document_access.can_read_document(
            self.session, self.actor, current
        ):
            return False
        return self.only is None or current.project_id == self.only

    async def _reads_everywhere(self) -> bool:
        if self._everywhere is None:
            self._everywhere = await access_service.holds_everywhere(
                self.session, self.actor, access_service.READ_PERMISSIONS
            )
        return self._everywhere
