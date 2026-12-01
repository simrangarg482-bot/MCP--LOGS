"""The one place agent paths turn a caller into `SearchFilters`.

Owned by: agents/. `retrieval` knows nothing about incidents or permissions
(`retrieval.schemas`), so the caller resolves what it may see; building every
filter here is what stops a new path from forgetting to.

Applied inside the search query:

* incident-derived documents the actor may not read are always excluded,
  judged against the live incident (`core.incidents.access`);
* projects the actor is explicitly denied (an override granting nothing) are
  always excluded;
* project scope: `retrieval_access_enforcement` decides whether the grants are
  ignored (`off`), only counted (`report`) or enforced (`enforce`).
"""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import service as access_service
from app.core.incidents import access as incident_access
from app.core.tenancy import service as tenancy_service
from app.retrieval.schemas import AccessGrant, SearchFilters
from app.shared.config.settings import get_settings
from app.shared.schemas import Identity


async def search_filters(
    session: AsyncSession,
    actor: Identity,
    *,
    permission_codes: frozenset[str] = frozenset(),
    repository: str | None = None,
    only_project_id: uuid.UUID | None = None,
    include_incident_content: bool = True,
) -> SearchFilters:
    """Filters for a search made on `actor`'s behalf. `only_project_id` and
    `include_incident_content=False` narrow incident content further -- see
    `core.incidents.access.hidden_incident_documents`.
    """
    enforcement = get_settings().retrieval_access_enforcement
    grants: tuple[AccessGrant, ...] = ()
    if enforcement != "off":
        scope = await access_service.readable_scope(session, actor)
        grants = _grants(scope)
    return SearchFilters(
        organization_id=actor.organization_id,
        grants=grants,
        enforcement=enforcement,
        permission_codes=permission_codes,
        repository=repository,
        excluded_documents=incident_access.hidden_incident_documents(
            actor, only_project_id=only_project_id, hide_all=not include_incident_content
        ),
        denied_project_ids=access_service.denied_projects(actor),
    )


async def all_projects_filters(session: AsyncSession, organization_id: uuid.UUID) -> SearchFilters:
    """For system jobs and operator tools, which act for no user: every project
    of one organization. Quarantined documents stay hidden. Whatever such a
    caller stores must be authorized again for each person who reads it.
    """
    projects = frozenset(
        await tenancy_service.list_organization_project_ids(session, organization_id)
    )
    return SearchFilters(
        organization_id=organization_id,
        grants=_grants(dict.fromkeys(access_service.READ_PERMISSIONS, projects)),
        enforcement=get_settings().retrieval_access_enforcement,
    )


def _grants(scope: dict[str, frozenset[uuid.UUID]]) -> tuple[AccessGrant, ...]:
    return tuple(
        AccessGrant(permission_code=code, project_ids=projects)
        for code, projects in sorted(scope.items())
        if projects
    )
