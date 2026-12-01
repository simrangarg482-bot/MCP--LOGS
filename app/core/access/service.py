"""Which projects an identity may read, per read permission.

No new rules: `Identity.has_permission` (organization rights, replaced per
project by a membership override) applied to the organization's projects.
Computed per request, so a revoked grant takes effect on the next one; nothing
here is cached.
"""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import PermissionDeniedError
from app.core.tenancy import service as tenancy_service
from app.core.users.service import require_permission
from app.shared.document_access import INCIDENT_READ, KNOWLEDGE_READ
from app.shared.schemas import Identity

READ_PERMISSIONS: tuple[str, ...] = (INCIDENT_READ, KNOWLEDGE_READ)
#: Views built from other people's questions (knowledge gaps, feedback
#: insights) can quote anything their askers could read, so their readers must
#: be able to read all of it.
CURATOR_VIEW_PERMISSIONS: tuple[str, ...] = ("knowledge:review", *READ_PERMISSIONS)


def denied_projects(actor: Identity) -> frozenset[uuid.UUID]:
    """Projects on which a membership override grants nothing at all."""
    return frozenset(p for p, codes in actor.project_permissions.items() if not codes)


async def holds_everywhere(
    session: AsyncSession, actor: Identity, codes: tuple[str, ...]
) -> bool:
    """Whether `actor` holds every code on every project of the organization."""
    projects = await tenancy_service.list_organization_project_ids(
        session, actor.organization_id
    )
    return all(actor.has_permission(c, project_id=p) for c in codes for p in projects)


async def require_permission_everywhere(
    session: AsyncSession, actor: Identity, *codes: str
) -> None:
    """For views that aggregate across the whole organization, such as knowledge
    gaps: each of `codes` organization-wide AND on every project. Someone
    restricted from any project is refused, because the aggregate cannot be split
    by project.
    """
    for code in codes:
        require_permission(actor, code)
    projects = await tenancy_service.list_organization_project_ids(
        session, actor.organization_id
    )
    for code in codes:
        if not all(actor.has_permission(code, project_id=p) for p in projects):
            raise PermissionDeniedError(
                "This view covers every project, so it needs this permission on all of them.",
                error_code="permission_denied",
                detail={"required_permission": code},
            )


async def readable_scope(
    session: AsyncSession, actor: Identity
) -> dict[str, frozenset[uuid.UUID]]:
    """`{permission code: project ids of the actor's organization on which they
    hold it}`. An empty set means none, never all.
    """
    projects = await tenancy_service.list_organization_project_ids(
        session, actor.organization_id
    )
    return {
        code: frozenset(p for p in projects if actor.has_permission(code, project_id=p))
        for code in READ_PERMISSIONS
    }
