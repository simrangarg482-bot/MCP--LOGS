"""P9 on real PostgreSQL: managing project access through the REST API, as
`ekip_app`, with real tokens and real row-level security.

Every test makes its own people (the seeded database is shared by the module),
and each access check reuses one token, so a change must take effect on the very
next request.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy.exc import DBAPIError

from app.api.deps import get_db_session
from app.api.main import create_app
from app.core.auth import service as auth_service
from app.core.exceptions import ConflictError
from app.core.users import project_access_service, role_service
from app.core.users import service as users_service
from app.core.users.role_schemas import ProjectAccessSet, RoleUpdate
from app.database.session import set_tenant_context
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.world import EMBEDDING, QUERY

_VECTOR = "[" + ",".join(f"{value:.8f}" for value in EMBEDDING) + "]"

MEMBER = ("incident:read", "knowledge:read")
ADMIN = (
    "incident:read", "incident:write", "postmortem:write", "postmortem:approve",
    "knowledge:read", "knowledge:review", "observability:read", "audit:read", "tenancy:manage",
)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


async def _role(app, permissions, *, org="one", name=None) -> uuid.UUID:
    role_id = (await _fetch(
        app.database, "INSERT INTO roles (organization_id, name) VALUES ($1,$2) RETURNING id",
        app.world.org[org], name or f"r-{uuid.uuid4().hex[:10]}",
    ))[0]["id"]
    for code in permissions:
        await _exec(
            app.database,
            "INSERT INTO permissions (code) VALUES ($1) ON CONFLICT (code) DO NOTHING", code,
        )
        await _exec(
            app.database,
            "INSERT INTO role_permissions SELECT $1, id FROM permissions WHERE code=$2",
            role_id, code,
        )
    return role_id


async def _person(app, permissions=MEMBER, *, org="one") -> SimpleNamespace:
    tag = uuid.uuid4().hex[:10]
    user_id = (await _fetch(
        app.database,
        "INSERT INTO users (email, display_name, is_active, email_verified_at) "
        "VALUES ($1,$2,true,now()) RETURNING id",
        f"{tag}@private.test", f"Person {tag}",
    ))[0]["id"]
    role = await _role(app, permissions, org=org)
    await _exec(
        app.database,
        "INSERT INTO user_roles (user_id, organization_id, role_id) VALUES ($1,$2,$3)",
        user_id, app.world.org[org], role,
    )
    token, _issued, _expires = auth_service._issue_access_token(user_id, app.world.org[org])
    return SimpleNamespace(
        id=user_id, org=org, role=role, tag=tag,
        headers={"Authorization": f"Bearer {token}"},
    )


async def _set_directly(app, person, project, *role_ids) -> None:
    """An override written by SQL: the state before this test starts."""
    for role_id in role_ids:
        await _exec(
            app.database,
            "INSERT INTO project_memberships (user_id, project_id, role_id) VALUES ($1,$2,$3)",
            person.id, app.world.project[project], role_id,
        )


async def _memberships(app, person, project) -> set[uuid.UUID]:
    rows = await _fetch(
        app.database,
        "SELECT role_id FROM project_memberships WHERE user_id=$1 AND project_id=$2",
        person.id, app.world.project[project],
    )
    return {row["role_id"] for row in rows}


@pytest.fixture()
async def api(app):
    application = create_app()

    async def session_dependency():
        async with app.scope() as session:
            yield session

    application.dependency_overrides[get_db_session] = session_dependency

    async def request(person, method, path, **kwargs):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://ekip.test") as client:
            return await client.request(method, path, headers=person.headers, **kwargs)

    return request


def _url(app, person, project="b", *, org="one", project_org_path=None) -> str:
    return (
        f"/organizations/{app.world.org[org]}/projects/{app.world.project[project]}"
        f"/members/{person.id}/roles"
    )


async def _put(api, app, actor, target, project="b", *, roles=(), deny=False, expected=(), **extra):
    body = {"expected_role_ids": [str(r) for r in expected], **extra}
    if deny:
        body["deny_all"] = True
    if roles:
        body["role_ids"] = [str(r) for r in roles]
    return await api(actor, "PUT", _url(app, target, project), json=body)


async def _delete(api, app, actor, target, project="b", *, expected, confirm=False):
    params = [("expected_role_ids", str(r)) for r in expected]
    if confirm:
        params.append(("confirm_widening", "true"))
    return await api(actor, "DELETE", _url(app, target, project), params=params)


async def _reads_b(api, app, person) -> bool:
    response = await api(person, "GET", f"/incidents/{app.world.incident['b']}")
    assert response.status_code in (200, 403, 404), response.text
    return response.status_code == 200


async def _document(app, project="b") -> uuid.UUID:
    """A published, reconciled general document with one searchable chunk."""
    key = f"P9-DOC-{uuid.uuid4().hex[:8]}"
    document = (await _fetch(
        app.database,
        "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
        "title, status, version, acl_permission_code) "
        "VALUES ($1,$2,'seeded',$3,$3,$3,'published',1,'knowledge:read') RETURNING id",
        app.world.org["one"], app.world.project[project], key,
    ))[0]["id"]
    await _exec(
        app.database,
        "INSERT INTO documentation_chunks (organization_id, project_id, document_id, chunk_index, "
        "content, embedding, source_offset_start, source_offset_end, acl_permission_code) "
        "VALUES ($1,$2,$3,0,$4,$5::vector,0,5,'knowledge:read')",
        app.world.org["one"], app.world.project[project], document, f"{QUERY} {key}", _VECTOR,
    )
    return document


async def _reads_document(api, person, document) -> bool:
    response = await api(person, "GET", f"/knowledge/{document}")
    assert response.status_code in (200, 403, 404), response.text
    return response.status_code == 200


async def _audit(app, target) -> list[tuple[str, dict]]:
    rows = await _fetch(
        app.database,
        "SELECT action, metadata::text AS metadata FROM audit_logs WHERE resource_id=$1 "
        "AND action LIKE 'project_access.%' ORDER BY occurred_at",
        target.id,
    )
    return [(row["action"], json.loads(row["metadata"])) for row in rows]


def _code(response) -> str:
    return response.json()["error_code"]


# --------------------------------------------------------------------------
# grant, revoke, block
# --------------------------------------------------------------------------


async def test_adding_and_removing_a_member_applies_to_the_next_request(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app, ())
    reader = await _role(app, MEMBER)
    assert not await _reads_b(api, app, target)

    added = await _put(api, app, admin, target, roles=[reader])
    assert added.status_code == 200, added.text
    assert added.json()["effective_permissions"] == sorted(MEMBER)
    assert added.json()["has_override"] and not added.json()["blocked"]
    assert await _reads_b(api, app, target)

    # removing it gives nothing back, so no confirmation is needed
    removed = await _delete(api, app, admin, target, expected=[reader])
    assert removed.status_code == 200, removed.text
    assert not removed.json()["has_override"]
    assert not await _reads_b(api, app, target)
    assert await _memberships(app, target, "b") == set()


async def test_blocking_denies_that_project_only(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    document = await _document(app)

    async def search() -> str:
        response = await api(
            target, "POST", "/search/recent-changes", json={"query": QUERY, "top_k": 50}
        )
        assert response.status_code == 200, response.text
        return response.text

    assert await _reads_b(api, app, target) and await _reads_document(api, target, document)
    assert "CANARY-B-GENERAL" in await search()

    blocked = await _put(api, app, admin, target, deny=True)
    assert blocked.status_code == 200, blocked.text
    view = blocked.json()
    assert view["blocked"] and view["effective_permissions"] == []
    assert view["roles"] == [project_access_service.DENY_ALL_ROLE_NAME]
    assert sorted(view["organization_permissions"]) == sorted(MEMBER)

    assert not await _reads_b(api, app, target)
    assert not await _reads_document(api, target, document)
    assert "CANARY-B-GENERAL" not in await search()  # even with enforcement off
    response = await api(target, "GET", f"/incidents/{app.world.incident['a']}")
    assert response.status_code == 200
    identity = await _identity(app, target)
    assert not identity.has_permission("knowledge:read", app.world.project["b"])
    assert identity.has_permission("knowledge:read", app.world.project["a"])

    # a second block reuses the same empty role
    other = await _person(app)
    again = await _put(api, app, admin, other, deny=True)
    assert again.json()["role_ids"] == view["role_ids"]


async def _identity(app, person):
    async with app.scope() as session:
        return await users_service.resolve_identity(session, person.id, app.world.org[person.org])


async def test_lifting_a_block_needs_confirmation_either_way(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    reader = await _role(app, MEMBER)
    [block] = (await _put(api, app, admin, target, deny=True)).json()["role_ids"]

    refused = await _delete(api, app, admin, target, expected=[block])
    assert refused.status_code == 409
    assert _code(refused) == "project_access.widening_unconfirmed"
    assert refused.json()["detail"]["permissions_gained"] == sorted(MEMBER)
    replaced = await _put(api, app, admin, target, roles=[reader], expected=[block])
    assert replaced.status_code == 409 and _code(replaced) == _code(refused)
    assert not await _reads_b(api, app, target)
    assert await _memberships(app, target, "b") == {uuid.UUID(block)}

    confirmed = await _delete(api, app, admin, target, expected=[block], confirm=True)
    assert confirmed.status_code == 200, confirmed.text
    assert await _reads_b(api, app, target)


async def test_removing_a_narrower_override_needs_confirmation(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    narrow = await _role(app, ("incident:read",))
    assert (await _put(api, app, admin, target, roles=[narrow])).status_code == 200
    document = await _document(app)
    assert not await _reads_document(api, target, document)

    refused = await _delete(api, app, admin, target, expected=[narrow])
    assert refused.status_code == 409
    assert refused.json()["detail"]["permissions_gained"] == ["knowledge:read"]
    assert (await _delete(api, app, admin, target, expected=[narrow], confirm=True)).status_code == 200
    assert await _reads_document(api, target, document)


@pytest.mark.parametrize(
    "body",
    (
        {"expected_role_ids": []},
        {"expected_role_ids": [], "role_ids": []},
        {"expected_role_ids": [], "deny_all": True, "role_ids": [str(uuid.uuid4())]},
        {"deny_all": True},
        {"expected_role_ids": [], "deny_all": True, "permissions": ["incident:read"]},
    ),
)
async def test_ambiguous_requests_change_nothing(app, api, body) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    block = await _role(app, ())
    await _set_directly(app, target, "b", block)
    response = await api(admin, "PUT", _url(app, target), json=body)
    assert response.status_code == 422, response.text
    assert await _memberships(app, target, "b") == {block}


async def test_a_stale_form_cannot_undo_a_block(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    reader = await _role(app, MEMBER)
    await _put(api, app, admin, target, roles=[reader])
    await _put(api, app, admin, target, deny=True, expected=[reader])

    for response in (
        await _put(api, app, admin, target, roles=[reader], expected=[reader], confirm_widening=True),
        await _put(api, app, admin, target, roles=[reader], expected=[], confirm_widening=True),
        await _delete(api, app, admin, target, expected=[reader], confirm=True),
    ):
        assert response.status_code == 409 and _code(response) == "project_access.changed"
    assert not await _reads_b(api, app, target)


async def test_two_simultaneous_edits_cannot_both_win(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    first, second = await _role(app, MEMBER), await _role(app, ("incident:read",))
    responses = await asyncio.gather(
        _put(api, app, admin, target, roles=[first]),
        _put(api, app, admin, target, roles=[second]),
    )
    assert sorted(r.status_code for r in responses) == [200, 409]
    assert len(await _memberships(app, target, "b")) == 1


async def test_editing_other_things_leaves_a_block_in_place(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    reader = await _role(app, MEMBER)
    [block] = (await _put(api, app, admin, target, deny=True)).json()["role_ids"]
    org = app.world.org["one"]

    # another project's override
    assert (await _put(api, app, admin, target, "a", roles=[reader])).status_code == 200
    assert (await _delete(api, app, admin, target, "a", expected=[reader])).status_code == 200
    # more organization-level roles
    extra = await _role(app, ADMIN)
    response = await api(
        admin, "POST", f"/organizations/{org}/members/{target.id}/roles",
        json={"role_id": str(extra)},
    )
    assert response.status_code == 201, response.text
    # editing the permissions of their organization role
    response = await api(
        admin, "PATCH", f"/organizations/{org}/roles/{target.role}",
        json={"permissions": ["incident:read", "knowledge:read", "knowledge:review"]},
    )
    assert response.status_code == 200, response.text
    assert not await _reads_b(api, app, target)

    # the block role itself can neither be given permissions nor deleted
    response = await api(
        admin, "PATCH", f"/organizations/{org}/roles/{block}",
        json={"permissions": ["incident:read"]},
    )
    assert response.status_code == 409 and _code(response) == "role.used_as_project_block"
    response = await api(admin, "DELETE", f"/organizations/{org}/roles/{block}")
    assert response.status_code == 409 and _code(response) == "role.in_use"
    assert not await _reads_b(api, app, target)
    listed = await api(admin, "GET", f"/organizations/{org}/roles")
    [row] = [r for r in listed.json() if r["id"] == block]
    assert row["project_membership_count"] >= 1 and row["member_count"] == 0


async def test_the_reserved_block_role_is_refused_once_it_has_permissions(app, api) -> None:
    admin = await _person(app, ADMIN, org="two")
    target = await _person(app, org="two")
    await _role(app, ("incident:read",), org="two", name=project_access_service.DENY_ALL_ROLE_NAME)
    response = await api(
        admin, "PUT", _url(app, target, "c", org="two"),
        json={"deny_all": True, "expected_role_ids": []},
    )
    assert response.status_code == 409, response.text
    assert _code(response) == "project_access.block_role_unavailable"
    assert await _memberships(app, target, "c") == set()
    await _exec(
        app.database, "DELETE FROM roles WHERE organization_id=$1 AND name=$2",
        app.world.org["two"], project_access_service.DENY_ALL_ROLE_NAME,
    )


async def test_a_block_waits_for_a_concurrent_role_edit(app) -> None:
    """The empty role gains a permission in an open transaction; blocking must
    wait for it and then refuse, never attach a role that now grants access."""
    admin = await _person(app, ADMIN, org="two")
    target = await _person(app, org="two")
    org = app.world.org["two"]
    role = await _role(app, (), org="two", name=project_access_service.DENY_ALL_ROLE_NAME)

    async def block():
        async with app.scope() as session:
            await set_tenant_context(session, org)
            actor = await users_service.resolve_identity(session, admin.id, org)
            return await project_access_service.set_project_access(
                session, actor, org, app.world.project["c"], target.id,
                ProjectAccessSet(deny_all=True, expected_role_ids=[]),
            )

    async with app.scope() as session:
        await set_tenant_context(session, org)
        actor = await users_service.resolve_identity(session, admin.id, org)
        await role_service.update_role(
            session, actor, org, role, RoleUpdate(permissions=["incident:read"])
        )
        pending = asyncio.create_task(block())
        done, _ = await asyncio.wait({pending}, timeout=1.0)
        assert not done, "the block did not wait for the role edit"
    with pytest.raises(ConflictError) as refusal:
        await pending
    assert refusal.value.error_code == "project_access.block_role_unavailable"
    assert await _memberships(app, target, "c") == set()
    await _exec(app.database, "DELETE FROM roles WHERE id=$1", role)


# --------------------------------------------------------------------------
# who may manage
# --------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ("member", "reviewer", "project_admin"))
async def test_people_without_organization_admin_rights_are_refused(app, api, kind) -> None:
    target = await _person(app)
    if kind == "member":
        actor = await _person(app)
    elif kind == "reviewer":
        actor = await _person(app, ("incident:read",))
        await _set_directly(
            app, actor, "b",
            await _role(app, ("incident:read", "knowledge:read", "knowledge:review")),
        )
    else:  # the admin permission held on one project only
        actor = await _person(app, MEMBER)
        await _set_directly(app, actor, "b", await _role(app, ADMIN))
    reader = await _role(app, MEMBER)
    block = await _role(app, ())
    await _set_directly(app, target, "b", block)
    listing = f"/organizations/{app.world.org['one']}/projects/{app.world.project['b']}/members"

    for response in (
        await api(actor, "GET", listing),
        await api(actor, "GET", _url(app, target)),
        await _put(api, app, actor, target, roles=[reader], expected=[block], confirm_widening=True),
        await _put(api, app, actor, actor, "a", roles=[reader]),  # to themselves
        await _delete(api, app, actor, target, expected=[block], confirm=True),
    ):
        assert response.status_code == 403, f"{kind}: {response.status_code} {response.text}"
    assert await _memberships(app, target, "b") == {block}
    assert await _memberships(app, actor, "a") == set()
    assert await _audit(app, target) == []


async def test_nothing_crosses_organizations(app, api) -> None:
    admin_one = await _person(app, ADMIN)
    admin_two = await _person(app, ADMIN, org="two")
    ours, theirs = await _person(app), await _person(app, org="two")
    their_role = await _role(app, MEMBER, org="two")
    reader = await _role(app, MEMBER)
    one, two = app.world.org["one"], app.world.org["two"]
    b, c = app.world.project["b"], app.world.project["c"]

    def put(actor, org, project, user, role):
        return api(
            actor, "PUT", f"/organizations/{org}/projects/{project}/members/{user.id}/roles",
            json={"role_ids": [str(role)], "expected_role_ids": []},
        )

    expectations = (
        (await put(admin_two, one, b, ours, reader), 403, "users.cross_organization_denied"),
        (await put(admin_two, two, b, theirs, their_role), 404, "project.not_found"),
        (await put(admin_one, one, c, ours, reader), 404, "project.not_found"),
        (await put(admin_one, one, b, theirs, reader), 404, "member.not_found"),
        (await put(admin_one, one, b, ours, their_role), 404, "role.not_found"),
        (await api(admin_two, "GET", f"/organizations/{one}/projects/{b}/members"),
         403, "users.cross_organization_denied"),
        (await api(admin_two, "GET", f"/organizations/{two}/projects/{b}/members"),
         404, "project.not_found"),
    )
    for response, status, code in expectations:
        assert (response.status_code, _code(response)) == (status, code), response.text
    for person in (ours, theirs):
        assert await _memberships(app, person, "b") == set() == await _memberships(app, person, "c")

    listed = await api(admin_one, "GET", f"/organizations/{one}/projects/{b}/members")
    ids = {row["user_id"] for row in listed.json()}
    assert str(ours.id) in ids and str(theirs.id) not in ids
    assert str(app.world.user["outsider"]) not in ids


async def test_the_database_refuses_a_foreign_role_and_hides_foreign_memberships(app) -> None:
    ours = await _person(app)
    their_role = await _role(app, MEMBER, org="two")
    with pytest.raises(DBAPIError, match="different organization"):
        async with app.scope() as session:
            await set_tenant_context(session, app.world.org["one"])
            await project_access_service.role_repository.replace_project_roles(
                session, app.world.org["one"], app.world.project["b"], ours.id, [their_role]
            )
    block = await _role(app, ())
    await _set_directly(app, ours, "b", block)
    async with app.scope() as session:
        await set_tenant_context(session, app.world.org["two"])
        # even asking for organization one: row-level security returns nothing
        found = await project_access_service.role_repository.project_role_ids_by_user(
            session, app.world.org["one"], app.world.project["b"]
        )
    assert found == {}


# --------------------------------------------------------------------------
# delegation
# --------------------------------------------------------------------------


async def test_only_permissions_the_actor_holds_on_the_project_can_be_given(app, api) -> None:
    limited = await _person(app, ("tenancy:manage", "incident:read"))
    target = await _person(app, ())
    knows = await _role(app, ("knowledge:read",))
    sees = await _role(app, ("incident:read",))

    refused = await _put(api, app, limited, target, roles=[knows])
    assert refused.status_code == 403 and _code(refused) == "role.permission_escalation"
    assert refused.json()["detail"]["permissions"] == ["knowledge:read"]
    assert (await _put(api, app, limited, target, roles=[sees])).status_code == 200
    assert await _memberships(app, target, "b") == {sees}


async def test_a_blocked_administrator_cannot_lift_blocks_on_that_project(app, api) -> None:
    restricted, other = await _person(app, ADMIN), await _person(app, ADMIN)
    target = await _person(app)
    reader = await _role(app, MEMBER)
    [block] = (await _put(api, app, other, restricted, deny=True)).json()["role_ids"]
    await _put(api, app, other, target, deny=True)

    for response in (
        await _delete(api, app, restricted, restricted, expected=[block], confirm=True),
        await _put(api, app, restricted, restricted, roles=[reader], expected=[block],
                   confirm_widening=True),
        await _delete(api, app, restricted, target, expected=[block], confirm=True),
        await _put(api, app, restricted, target, roles=[reader], expected=[block],
                   confirm_widening=True),
    ):
        assert response.status_code == 403, response.text
        assert _code(response) == "role.permission_escalation"
    assert not await _reads_b(api, app, restricted) and not await _reads_b(api, app, target)

    # taking access away needs no permission on the project
    third = await _person(app)
    assert (await _put(api, app, restricted, third, deny=True)).status_code == 200
    # and they still administer the organization, including other projects
    assert (await _put(api, app, restricted, third, "a", roles=[reader])).status_code == 200
    assert (await _delete(api, app, other, restricted, expected=[block], confirm=True)).status_code == 200


async def test_an_administrator_may_restrict_themselves_but_not_undo_it(app, api) -> None:
    admin = await _person(app, ADMIN)
    own = await _put(api, app, admin, admin, deny=True)
    assert own.status_code == 200, own.text
    [block] = own.json()["role_ids"]
    undo = await _delete(api, app, admin, admin, expected=[block], confirm=True)
    assert undo.status_code == 403
    # organization administration is untouched by a project block
    assert (await api(admin, "GET", _url(app, admin))).status_code == 200


async def test_editing_a_project_role_needs_the_permission_on_that_project(app, api) -> None:
    restricted, other = await _person(app, ADMIN), await _person(app, ADMIN)
    target = await _person(app, ())
    narrow = await _role(app, ("incident:read",))
    await _put(api, app, other, target, roles=[narrow])
    await _put(api, app, other, restricted, deny=True)
    path = f"/organizations/{app.world.org['one']}/roles/{narrow}"
    wider = {"permissions": ["incident:read", "knowledge:read"]}

    refused = await api(restricted, "PATCH", path, json=wider)
    assert refused.status_code == 403 and _code(refused) == "role.permission_escalation"
    document = await _document(app)
    assert not await _reads_document(api, target, document)
    assert (await api(other, "PATCH", path, json=wider)).status_code == 200
    assert await _reads_document(api, target, document)


# --------------------------------------------------------------------------
# custom roles and knowledge:read
# --------------------------------------------------------------------------


async def test_knowledge_read_on_a_custom_role_controls_project_documents(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app, ())
    org = app.world.org["one"]
    created = await api(
        admin, "POST", f"/organizations/{org}/roles",
        json={"name": f"Project reader {target.tag}", "permissions": ["incident:read"]},
    )
    assert created.status_code == 201, created.text
    role = created.json()["id"]
    document = await _document(app)
    assert (await _put(api, app, admin, target, roles=[role])).status_code == 200
    assert await _reads_b(api, app, target)
    assert not await _reads_document(api, target, document)

    for permissions, readable in (
        (["incident:read", "knowledge:read"], True),
        (["incident:read"], False),
    ):
        response = await api(
            admin, "PATCH", f"/organizations/{org}/roles/{role}", json={"permissions": permissions}
        )
        assert response.status_code == 200, response.text
        assert await _reads_document(api, target, document) is readable


async def test_several_project_roles_combine(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app, ())
    sees, knows = await _role(app, ("incident:read",)), await _role(app, ("knowledge:read",))
    response = await _put(api, app, admin, target, roles=[sees, knows])
    assert response.json()["effective_permissions"] == sorted(MEMBER)
    narrowed = await _put(api, app, admin, target, roles=[sees], expected=[sees, knows])
    assert narrowed.json()["effective_permissions"] == ["incident:read"]


# --------------------------------------------------------------------------
# reading, profile, audit
# --------------------------------------------------------------------------


async def test_the_list_shows_inherited_overridden_and_blocked_members(app, api) -> None:
    admin = await _person(app, ADMIN)
    inherits, overridden, blocked, gone = [await _person(app) for _ in range(4)]
    narrow = await _role(app, ("incident:read",))
    await _put(api, app, admin, overridden, roles=[narrow])
    await _put(api, app, admin, blocked, deny=True)
    response = await api(
        admin, "POST", f"/organizations/{app.world.org['one']}/members/{gone.id}/deactivate",
        json={"reason": "left"},
    )
    assert response.status_code == 200, response.text

    listing = await api(
        admin, "GET",
        f"/organizations/{app.world.org['one']}/projects/{app.world.project['b']}/members",
    )
    rows = {row["user_id"]: row for row in listing.json()}

    def shape(person):
        row = rows[str(person.id)]
        return row["has_override"], row["blocked"], row["effective_permissions"], row["is_active"]

    assert shape(inherits) == (False, False, sorted(MEMBER), True)
    assert shape(overridden) == (True, False, ["incident:read"], True)
    assert shape(blocked) == (True, True, [], True)
    assert shape(gone) == (False, False, sorted(MEMBER), False)
    missing = await _delete(api, app, admin, inherits, expected=[uuid.uuid4()])
    assert missing.status_code == 409


async def test_the_profile_reports_project_overrides(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    assert (await api(target, "GET", "/auth/me")).json()["project_permissions"] == []
    await _put(api, app, admin, target, deny=True)
    reviewer = await _role(app, ("incident:read", "knowledge:review"))
    await _put(api, app, admin, target, "a", roles=[reviewer])
    profile = (await api(target, "GET", "/auth/me")).json()
    found = {row["project_id"]: row["permissions"] for row in profile["project_permissions"]}
    assert found == {
        str(app.world.project["b"]): [],
        str(app.world.project["a"]): ["incident:read", "knowledge:review"],
    }


async def test_changes_are_audited_with_identifiers_only(app, api) -> None:
    admin, target = await _person(app, ADMIN), await _person(app)
    [block] = (await _put(api, app, admin, target, deny=True)).json()["role_ids"]
    await _put(api, app, admin, target, deny=True, expected=[block])  # no change
    await _delete(api, app, admin, target, expected=[block])  # refused
    await _delete(api, app, admin, target, expected=[block], confirm=True)

    events = await _audit(app, target)
    assert [action for action, _ in events] == ["project_access.set", "project_access.remove"]
    project = str(app.world.project["b"])
    assert events[0][1] == {
        "project_id": project, "roles_added": [block], "roles_removed": [], "blocked": True,
        "permissions_gained": [], "permissions_lost": sorted(MEMBER),
    }
    assert events[1][1] == {
        "project_id": project, "roles_added": [], "roles_removed": [block], "blocked": False,
        "permissions_gained": sorted(MEMBER), "permissions_lost": [],
    }
    text = json.dumps(events)
    assert target.tag not in text and "@" not in text
    actors = await _fetch(
        app.database,
        "SELECT DISTINCT actor FROM audit_logs WHERE resource_id=$1 "
        "AND action LIKE 'project_access.%'", target.id,
    )
    assert [row["actor"] for row in actors] == [f"user:{admin.id}"]


# --------------------------------------------------------------------------
# negative control
# --------------------------------------------------------------------------


async def test_negative_control_a_missing_delegation_check_is_detected(
    app, api, monkeypatch
) -> None:
    restricted, other = await _person(app, ADMIN), await _person(app, ADMIN)
    [block] = (await _put(api, app, other, restricted, deny=True)).json()["role_ids"]
    monkeypatch.setattr(
        project_access_service, "_assert_actor_holds_on_project", lambda *args: None
    )
    await _delete(api, app, restricted, restricted, expected=[block], confirm=True)
    assert await _reads_b(api, app, restricted), "this suite would not notice self-unblocking"
