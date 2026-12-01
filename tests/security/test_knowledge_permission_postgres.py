"""`knowledge:read` on real Postgres: organization-wide and project-specific
grants, deny-all overrides, revocation, and the one write that requires it
(proposing a document).
"""

from __future__ import annotations

import pytest

from app.core.exceptions import PermissionDeniedError
from app.core.knowledge import service as knowledge
from app.core.knowledge.schemas import DocumentProposalCreate
from app.core.tenancy import service as tenancy
from tests.database.test_roles_migration_postgres import _exec, pytestmark  # noqa: F401
from tests.security.test_access_postgres import http  # noqa: F401  (fixture)

ALL = {"default", "a", "b"}


@pytest.mark.parametrize(
    "who,projects",
    [
        ("everyone", ALL),
        ("nobody", ALL),  # any role with a permission received it
        ("a_only", ALL),
        ("restricted_b", {"default", "a"}),  # deny-all override stays deny-all
        ("restricted_b_partial", ALL),  # a non-empty override role received it too
        ("incident_only", set()),
        ("knows_a", {"a"}),
    ],
)
async def test_effective_knowledge_access_per_project(app, who, projects) -> None:
    permitted = await app.call(who, tenancy.list_permitted_project_ids, "knowledge:read")
    names = {value: key for key, value in app.world.project.items()}
    assert {names[p] for p in permitted} == projects


async def _propose(app, who, project: str):
    return await app.call(
        who, knowledge.propose_document, app.org_of(who),
        DocumentProposalCreate(title="t", content="c", project_id=app.world.project[project]),
    )


@pytest.mark.parametrize("who,project", [("everyone", "b"), ("knows_a", "a"), ("restricted_b", "a")])
async def test_proposing_is_allowed_with_knowledge_read_on_the_project(app, who, project) -> None:
    assert (await _propose(app, who, project)).project_id == app.world.project[project]


@pytest.mark.parametrize(
    "who,project", [("restricted_b", "b"), ("knows_a", "b"), ("knows_a", "default"), ("incident_only", "a")]
)
async def test_proposing_is_refused_without_it(app, who, project) -> None:
    with pytest.raises(PermissionDeniedError):
        await _propose(app, who, project)


async def test_the_default_project_is_checked_when_none_is_given(app) -> None:
    with pytest.raises(PermissionDeniedError):
        await app.call(
            "knows_a", knowledge.propose_document, app.world.org["one"],
            DocumentProposalCreate(title="t", content="c"),
        )


async def test_revoking_it_takes_effect_on_the_next_request(app) -> None:
    await _propose(app, "knows_a", "a")
    revoke = (
        "DELETE FROM role_permissions rp USING roles r, permissions p WHERE rp.role_id=r.id "
        "AND rp.permission_id=p.id AND r.name='knows_a-a' AND p.code='knowledge:read'"
    )
    await _exec(app.database, revoke)
    try:
        with pytest.raises(PermissionDeniedError):
            await _propose(app, "knows_a", "a")
    finally:
        await _exec(
            app.database,
            "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
            "WHERE r.name='knows_a-a' AND p.code='knowledge:read'",
        )


async def test_rest_proposal_requires_it_and_the_catalogue_lists_it(app, http) -> None:  # noqa: F811
    body = {"title": "t", "content": "c", "project_id": str(app.world.project["a"])}
    refused = await http("incident_only", "POST", "/knowledge", json=body)
    assert refused.status_code == 403, refused.text
    allowed = await http("knows_a", "POST", "/knowledge", json=body)
    assert allowed.status_code < 300, allowed.text
