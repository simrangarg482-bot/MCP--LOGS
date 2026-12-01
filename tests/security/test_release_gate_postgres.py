"""P10 release gate on real PostgreSQL, as `ekip_app`.

1. Revocation sweep: one person reads project B through every content surface,
   an administrator blocks them through the product's own API, and the same
   token then gets nothing of project B from any read route, search, agent, MCP
   tool or model prompt.
2. Every GET route is classified, so a new route cannot go unexamined.
3. Editing is not a way to read.
4. `report` mode: what it measures, what it logs, and what it does not protect.

The embedding model and the language model are fakes; every prompt is recorded.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime

import httpx
import pytest

from app.agents import access as agent_access
from app.api.deps import get_arq_pool, get_db_session
from app.api.main import create_app
from app.core.action_items import service as action_items
from app.core.action_items.schemas import ActionItemCreate
from app.core.incidents import service as incidents
from app.retrieval.pgvector import store as store_module
from app.retrieval.pgvector.store import PgVectorStore
from app.shared.config.settings import get_settings
from app.shared.schemas import EvidenceItem, InvestigationResult, RootCauseHypothesis
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.test_project_access_postgres import (
    ADMIN,
    _person,
    _put,
    _role,
    _set_directly,
)
from tests.security.world import EMBEDDING, QUERY

_VECTOR = "[" + ",".join(f"{value:.8f}" for value in EMBEDDING) + "]"
#: Everything a non-administrator can hold.
READER = (
    "incident:read", "incident:write", "postmortem:write", "postmortem:approve",
    "knowledge:read", "knowledge:review", "observability:read", "audit:read",
)
MARKER = re.compile(r"ZB[0-9a-f]{6}-[A-Z]+-END")


def markers(value) -> set[str]:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return set(MARKER.findall(text))


@pytest.fixture()
async def api(app, monkeypatch):
    """The real REST application. Redis is the only thing replaced: the job
    queue is a stub, and the action-item ledger is switched on."""
    monkeypatch.setattr(get_settings(), "action_ledger_enabled", True)
    application = create_app()

    async def session_dependency():
        async with app.scope() as session:
            yield session

    class _Queue:
        async def enqueue_job(self, *args, **kwargs):
            return None

    application.dependency_overrides[get_db_session] = session_dependency
    application.dependency_overrides[get_arq_pool] = _Queue

    async def request(person, method, path, **kwargs):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://ekip.test") as client:
            return await client.request(method, path, headers=person.headers, **kwargs)

    return request


# --------------------------------------------------------------------------
# planted content of project B
# --------------------------------------------------------------------------


async def _incident(app, project: str, text: str) -> uuid.UUID:
    return (await _fetch(
        app.database,
        "INSERT INTO incidents (organization_id, project_id, title, description, status, severity, "
        "reported_by) VALUES ($1,$2,$3,$3,'closed','high',$4) RETURNING id",
        app.world.org["one"], app.world.project[project], f"{QUERY} {text}",
        app.world.user["everyone"],
    ))[0]["id"]


async def _document(app, project, marker, chunk_marker, *, status="published",
                    acl="knowledge:read", chunk_project=None, column="") -> uuid.UUID:
    document = (await _fetch(
        app.database,
        "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
        "title, status, version, acl_permission_code, source_url) "
        "VALUES ($1,$2,'manual',$3,$3,$3,$4,1,$5,$6) RETURNING id",
        app.world.org["one"], app.world.project[project], marker, status,
        acl if status == "published" else None, f"https://example.test/{uuid.uuid4().hex}",
    ))[0]["id"]
    await _exec(
        app.database,
        "INSERT INTO document_metadata (document_id, key, value) VALUES ($1,'content',$2)",
        document, f"{marker} body",
    )
    if column:
        await _exec(app.database, f"UPDATE documents SET {column} WHERE id='{document}'")
    if status == "published":
        await _exec(
            app.database,
            "INSERT INTO documentation_chunks (organization_id, project_id, document_id, "
            "chunk_index, content, embedding, source_offset_start, source_offset_end, "
            "acl_permission_code) VALUES ($1,$2,$3,0,$4,$5::vector,0,5,$6)",
            app.world.org["one"], app.world.project[chunk_project or project], document,
            f"{QUERY} {chunk_marker}", _VECTOR, acl,
        )
    return document


async def _plant(app, api, target, admin):
    """Project B content of every stored kind, all carrying this run's tag."""
    tag = f"ZB{uuid.uuid4().hex[:6]}"

    def m(kind: str) -> str:
        return f"{tag}-{kind}-END"

    org, project = app.world.org["one"], app.world.project["b"]
    ids: dict[str, uuid.UUID] = {}
    ids["incident"] = await _incident(app, "b", m("INCIDENT"))
    ids["a_incident"] = await _incident(app, "a", "host")
    ids["document"] = await _document(app, "b", m("DOC"), m("CHUNK"))
    ids["proposal"] = await _document(app, "b", m("PROPOSAL"), "", status="proposed")
    for key, status, label in (("postmortem", "approved", "ROOTCAUSE"),):
        ids[key] = (await _fetch(
            app.database,
            "INSERT INTO postmortems (organization_id, incident_id, status, root_cause, "
            "action_items, generated_by) VALUES ($1,$2,$3,$4,'[]'::jsonb,'user:x') RETURNING id",
            org, ids["incident"], status, f"{QUERY} {m(label)}",
        ))[0]["id"]

    response = await api(
        admin, "POST", f"/incidents/{ids['incident']}/timeline", json={"note": m("NOTE")}
    )
    assert response.status_code in (200, 201), response.text

    # an investigation saved on a project-A incident that cites a B document
    result = InvestigationResult(
        evidence=[EvidenceItem(
            source="jira", reference=f"ref:{tag}", summary=m("EVIDENCE"),
            retrieved_at=datetime.now(UTC), document_id=ids["document"],
        )],
        hypotheses=[RootCauseHypothesis(
            description=m("HYPOTHESIS"), confidence=0.5, supporting_evidence_ids=[f"ref:{tag}"],
        )],
        suggested_owner_team=m("TEAM"),
        suggested_next_steps=[m("STEP")],
        critique_issues=[m("ISSUE")],
    )
    await app.call("everyone", incidents.record_investigation_result, org, ids["a_incident"], result)

    async def add_item(session, actor):
        return await action_items.add_item(
            session, actor, ids["postmortem"], ActionItemCreate(description=m("ACTION"))
        )

    ids["action_item"] = (await app.call("everyone", add_item)).id

    for key, body in (
        ("project_memory", {"scope": "project", "project_id": str(project), "content": m("PMEMORY")}),
        ("user_memory", {"scope": "user", "source_type": "incident",
                         "source_id": str(ids["incident"]), "content": m("UMEMORY")}),
    ):
        response = await api(target, "POST", "/memories", json={"memory_type": "fact", **body}) \
            if key == "user_memory" else None
        if key == "project_memory":
            membership = await _role(app, READER)
            await _set_directly(app, target, "b", membership)
            ids["membership"] = membership
            response = await api(target, "POST", "/memories", json={"memory_type": "fact", **body})
        assert response.status_code == 201, response.text
        ids[key] = uuid.UUID(response.json()["id"])

    await _exec(
        app.database,
        "INSERT INTO knowledge_graph_edges (organization_id, project_id, source_entity_type, "
        "source_entity_id, relationship_type, target_entity_type, target_entity_id, "
        "provenance_type, status, created_by) VALUES "
        "($1,$2,'document',$3,'documents','incident',$4,'deterministic_extraction','active','test')",
        org, project, ids["document"], ids["incident"],
    )
    ids["finding"] = (await _fetch(
        app.database,
        "INSERT INTO proactive_findings (organization_id, project_id, finding_type, status, title, "
        "summary, fingerprint, support_count, detector_name, first_seen_at, last_seen_at) VALUES "
        "($1,$2,'incident_multi_document','active',$3,$3,$4,4,'test',now(),now()) RETURNING id",
        org, project, m("FINDING"), tag,
    ))[0]["id"]
    # enough supporting documents for the finding to be shown at all
    extra = [await _document(app, "b", m(f"SUPPORT{n}"), "support") for n in ("X", "Y", "Z")]
    for kind, entity, role in (
        ("incident", ids["incident"], "anchor_incident"),
        ("document", ids["document"], "supporting_document"),
        *(("document", document, "supporting_document") for document in extra),
    ):
        await _exec(
            app.database,
            "INSERT INTO proactive_finding_evidence (finding_id, entity_type, entity_id, role) "
            "VALUES ($1,$2,$3,$4)", ids["finding"], kind, entity, role,
        )
    ids["gap"] = (await _fetch(
        app.database,
        "INSERT INTO knowledge_gap_reports (organization_id, suggested_topic, topic_embedding, "
        "supporting_execution_ids, suggested_action, status) VALUES "
        "($1,$2,$3::jsonb,'[]'::jsonb,'new_runbook','open') RETURNING id",
        org, m("GAP"), _VECTOR,
    ))[0]["id"]
    return tag, ids


# --------------------------------------------------------------------------
# every read route
# --------------------------------------------------------------------------

#: Routes that serve no tenant content, or are for administrators / other
#: audiences. Anything not here must be called by the sweep.
NOT_SWEPT = {
    "/health", "/ready", "/auth/{org_slug}/sso-options", "/auth/{org_slug}/login",
    "/auth/organizations", "/auth/me", "/observability/mcp/tools",
    "/observability/ingestion/queue",  # needs Redis; counts only
}
NOT_SWEPT_PREFIXES = (
    "/platform/",  # platform operators, separate identity
    "/scim/", "/organizations/{organization_id}/scim",  # provisioning; no content
    "/users/{user_id}/data-deletion",  # tenancy:manage; counts only
    "/organizations/{organization_id}/sso",
    "/organizations/{organization_id}/access-rules",
    "/organizations/{organization_id}/invitations",
    "/organizations/{organization_id}/roles",
    "/organizations/{organization_id}/permissions",
    "/organizations/{organization_id}/members/{user_id}/status",
    "/organizations/{organization_id}/projects/{project_id}/members",  # P9: administrators
    "/tenancy/connectors",  # tenancy:manage
)


def _swept_calls(app, tag: str, ids) -> dict[str, list[str]]:
    """route template -> concrete URLs aimed at project B."""
    org = app.world.org["one"]
    i = ids["incident"]
    graph = "/knowledge-graph/entities/{}/{}/{}"
    return {
        "/incidents": ["/incidents?limit=100"],
        "/incidents/{incident_id}": [f"/incidents/{i}"],
        "/incidents/{incident_id}/timeline": [
            f"/incidents/{i}/timeline", f"/incidents/{ids['a_incident']}/timeline",
        ],
        "/incidents/{incident_id}/postmortem": [f"/incidents/{i}/postmortem"],
        "/ask/history": ["/ask/history?limit=100"],
        "/ask/executions/{execution_id}/feedback": [f"/ask/executions/{uuid.uuid4()}/feedback"],
        "/feedback/insights": ["/feedback/insights"],
        "/postmortems/{postmortem_id}": [f"/postmortems/{ids['postmortem']}"],
        "/action-items": ["/action-items?limit=100"],
        "/action-items/{item_id}": [f"/action-items/{ids['action_item']}"],
        "/action-items/{item_id}/history": [f"/action-items/{ids['action_item']}/history"],
        "/knowledge": ["/knowledge?limit=100"],
        "/knowledge/proposed": ["/knowledge/proposed?limit=100"],
        "/knowledge/gaps": ["/knowledge/gaps"],
        "/knowledge/{document_id}": [
            f"/knowledge/{ids['document']}", f"/knowledge/{ids['proposal']}",
        ],
        "/observability/agents": ["/observability/agents"],
        "/observability/storage": ["/observability/storage"],
        "/observability/mcp": ["/observability/mcp"],
        "/observability/ingestion": ["/observability/ingestion"],
        "/organizations": ["/organizations"],
        "/organizations/{organization_id}": [f"/organizations/{org}"],
        "/organizations/{organization_id}/projects": [f"/organizations/{org}/projects"],
        "/organizations/{organization_id}/members": [f"/organizations/{org}/members"],
        "/organizations/{organization_id}/audit": [f"/organizations/{org}/audit?limit=100"],
        "/memories": ["/memories?limit=100"],
        "/memories/{memory_id}": [
            f"/memories/{ids['project_memory']}", f"/memories/{ids['user_memory']}",
        ],
        "/knowledge-graph/entities/{entity_type}/{entity_id}/relationships": [
            graph.format("incident", i, "relationships"),
            graph.format("document", ids["document"], "relationships"),
        ],
        "/knowledge-graph/entities/{entity_type}/{entity_id}/related": [
            graph.format("incident", i, "related"),
            graph.format("postmortem", ids["postmortem"], "related"),
        ],
        "/insights": ["/insights?limit=100"],
        "/insights/{finding_id}": [f"/insights/{ids['finding']}"],
    }


def test_every_get_route_is_classified() -> None:
    paths = {p for p, ops in create_app().openapi()["paths"].items() if "get" in ops}
    ids = dict.fromkeys(
        ("incident", "a_incident", "postmortem", "action_item", "document", "proposal",
         "project_memory", "user_memory", "finding"),
        uuid.uuid4(),
    )

    class _World:
        org = {"one": uuid.uuid4()}

    class _App:
        world = _World()

    swept = set(_swept_calls(_App(), "x", ids))
    unclassified = {
        p for p in paths - swept - NOT_SWEPT if not p.startswith(NOT_SWEPT_PREFIXES)
    }
    assert not unclassified, f"classify these GET routes in the release gate: {unclassified}"
    assert swept <= paths, f"stale entries: {swept - paths}"


async def _sweep(app, api, who, tag, ids) -> dict[str, set[str]]:
    """{surface: markers seen} over every read route and read-like POST."""
    seen: dict[str, set[str]] = {}
    for template, urls in _swept_calls(app, tag, ids).items():
        for url in urls:
            response = await api(who, "GET", url)
            assert response.status_code < 500, f"{url}: {response.status_code} {response.text[:300]}"
            assert response.status_code != 422, f"{url}: {response.text[:300]}"
            seen.setdefault(template, set()).update(markers(response.text))
    posts = (
        ("/search/recent-changes", {"query": QUERY, "top_k": 50}),
        ("/search/similar-incidents", {"description": QUERY, "top_k": 50}),
        ("/ask", {"query": QUERY}),
        (f"/incidents/{ids['a_incident']}/investigate", None),
        (f"/incidents/{ids['incident']}/investigate", None),
        (f"/incidents/{ids['incident']}/postmortem", None),
        ("/knowledge-graph/relationships", {
            "source_entity_type": "incident", "source_entity_id": str(ids["incident"]),
            "relationship_type": "related_to",
            "target_entity_type": "incident", "target_entity_id": str(ids["a_incident"]),
        }),
    )
    for url, body in posts:
        response = await api(who, "POST", url, json=body)
        assert response.status_code < 500, f"{url}: {response.status_code} {response.text[:300]}"
        seen.setdefault(f"POST {url.split('?')[0]}", set()).update(markers(response.text))
    return seen


async def _mcp_outputs(app, monkeypatch, who, ids) -> list:
    """Every MCP tool and resource that can return content, as `who`."""
    from app.core.auth import service as auth_service
    from app.database.session import set_tenant_context
    from app.mcp import servers
    from app.mcp.oauth.constants import MCP_SCOPE, mcp_resource_identifier
    from app.mcp.resources import document_resource, incident_resource
    from app.mcp.tools import (
        ask_question,
        generate_postmortem,
        investigate_incident,
        propose_runbook_update,
        search_recent_changes,
        search_similar_incidents,
    )

    resource = mcp_resource_identifier()
    token, _issued, _expires = auth_service._issue_access_token(
        who.id, app.world.org["one"], scope=MCP_SCOPE, audience=resource, issuer=resource
    )
    monkeypatch.setattr(servers.server, "session_factory", app.scope)
    monkeypatch.setattr(servers.server, "set_tenant_context", set_tenant_context)
    for module in (
        ask_question, generate_postmortem, investigate_incident, propose_runbook_update,
        search_recent_changes, search_similar_incidents, document_resource, incident_resource,
    ):
        monkeypatch.setattr(module, "extract_bearer_token", lambda ctx: token)

    calls = {
        "ask": lambda: ask_question.ask_question(QUERY, None),
        "recent": lambda: search_recent_changes.search_recent_changes(QUERY, None),
        "similar": lambda: search_similar_incidents.search_similar_incidents(QUERY, None),
        "investigate-a": lambda: investigate_incident.investigate_incident(str(ids["a_incident"]), None),
        "investigate-b": lambda: investigate_incident.investigate_incident(str(ids["incident"]), None),
        "document": lambda: document_resource.get_document_resource(str(ids["document"]), None),
        "proposal": lambda: document_resource.get_document_resource(str(ids["proposal"]), None),
        "incident": lambda: incident_resource.get_incident_resource(str(ids["incident"]), None),
        "postmortem": lambda: generate_postmortem.generate_postmortem(str(ids["incident"]), None),
        "propose": lambda: propose_runbook_update.propose_runbook_update(
            "t", "c", None, source_incident_id=str(ids["incident"])
        ),
    }
    outputs = []
    for name, call in calls.items():
        try:
            outputs.append((name, markers(await call()), None))
        except Exception as exc:  # noqa: BLE001 -- refusals are expected; their text is checked
            detail = getattr(exc, "detail", None)
            outputs.append((name, markers(f"{exc} {detail}"), type(exc).__name__))
    return outputs


@pytest.mark.parametrize("mode", ("off", "enforce"))
async def test_blocking_removes_a_project_from_every_surface(
    app, api, monkeypatch, mode
) -> None:
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
    admin, target = await _person(app, ADMIN), await _person(app, READER)
    tag, ids = await _plant(app, api, target, admin)

    before = await _sweep(app, api, target, tag, ids)
    everything = set().union(*before.values())

    def m(kind: str) -> str:
        return f"{tag}-{kind}-END"

    # positive control: each surface really can carry project B before the block
    for surface, kind in (
        ("/incidents", "INCIDENT"),
        ("/incidents/{incident_id}", "INCIDENT"),
        ("/incidents/{incident_id}/timeline", "NOTE"),
        ("/incidents/{incident_id}/timeline", "EVIDENCE"),
        ("/incidents/{incident_id}/timeline", "HYPOTHESIS"),
        ("/postmortems/{postmortem_id}", "ROOTCAUSE"),
        ("/action-items", "ACTION"),
        ("/knowledge", "DOC"),
        ("/knowledge/{document_id}", "DOC"),
        ("/knowledge/proposed", "PROPOSAL"),
        ("/memories", "PMEMORY"),
        ("/memories", "UMEMORY"),
        ("/insights", "FINDING"),
        ("/knowledge-graph/entities/{entity_type}/{entity_id}/relationships", "DOC"),
        ("POST /search/recent-changes", "CHUNK"),
    ):
        assert m(kind) in before[surface], f"positive control {surface} {kind}: {before[surface]}"
    assert m("CHUNK") in markers(app.llm.everything), "the model saw B content before the block"
    mcp_before = await _mcp_outputs(app, monkeypatch, target, ids)
    assert any(found for _name, found, _error in mcp_before), mcp_before
    assert len(everything) >= 10

    blocked = await _put(
        api, app, admin, target, deny=True, expected=[ids["membership"]]
    )
    assert blocked.status_code == 200, blocked.text
    app.llm.prompts.clear()

    # the same token, the next requests
    after = await _sweep(app, api, target, tag, ids)
    leaked = {surface: found for surface, found in after.items() if found}
    assert not leaked, leaked
    mcp_after = await _mcp_outputs(app, monkeypatch, target, ids)
    assert not [(n, f) for n, f, _e in mcp_after if f], mcp_after
    assert not markers(app.llm.everything), markers(app.llm.everything)

    # and an unrestricted colleague still sees it, so nothing was simply deleted
    colleague = await _person(app, READER)
    again = await _sweep(app, api, colleague, tag, ids)
    assert m("ROOTCAUSE") in again["/postmortems/{postmortem_id}"]
    assert m("DOC") in again["/knowledge"]


@pytest.mark.parametrize("mode", ("off", "enforce"))
async def test_a_document_moved_to_a_blocked_project_follows_the_block(
    app, api, monkeypatch, mode
) -> None:
    """Project reassignment: access follows the row the next time it is read."""
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
    admin, target = await _person(app, ADMIN), await _person(app, READER)
    assert (await _put(api, app, admin, target, deny=True)).status_code == 200
    tag = f"ZB{uuid.uuid4().hex[:6]}"
    document = await _document(app, "a", f"{tag}-MOVED-END", f"{tag}-MOVEDCHUNK-END")

    async def visible() -> tuple[bool, bool]:
        opened = await api(target, "GET", f"/knowledge/{document}")
        found = await api(
            target, "POST", "/search/recent-changes", json={"query": QUERY, "top_k": 50}
        )
        return opened.status_code == 200, f"{tag}-MOVEDCHUNK-END" in found.text

    assert await visible() == (True, True)
    for table in ("documents", "documentation_chunks"):
        column = "id" if table == "documents" else "document_id"
        await _exec(
            app.database, f"UPDATE {table} SET project_id=$1 WHERE {column}=$2",
            app.world.project["b"], document,
        )
    assert await visible() == (False, False)


@pytest.mark.parametrize(
    "change",
    ("superseded_at=now()", "deleted_at=now()", "acl_permission_code='system:quarantined'"),
)
@pytest.mark.parametrize("mode", ("off", "report", "enforce"))
async def test_retired_documents_never_come_back_from_search(
    app, api, monkeypatch, mode, change
) -> None:
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
    reader = await _person(app, READER)
    tag = f"ZB{uuid.uuid4().hex[:6]}"
    await _document(app, "a", f"{tag}-LIVE-END", f"{tag}-LIVECHUNK-END")
    await _document(app, "a", f"{tag}-GONE-END", f"{tag}-GONECHUNK-END", column=change)

    async def run(session, actor):
        filters = await agent_access.search_filters(session, actor)
        store = PgVectorStore()
        results = []
        results += await store.search(session, "documentation", list(EMBEDDING), filters, 100)
        results += await store.search_all(session, list(EMBEDDING), filters, 100)
        results += await store.lexical_search(session, "documentation", QUERY, filters, 100)
        results += await store.lexical_search_all(session, QUERY, filters, 100)
        return " ".join(r.content for r in results)

    async with app.scope() as session:
        from app.core.users import service as users_service

        actor = await users_service.resolve_identity(session, reader.id, app.world.org["one"])
        text = await run(session, actor)
    assert f"{tag}-LIVECHUNK-END" in text and f"{tag}-GONECHUNK-END" not in text


# --------------------------------------------------------------------------
# editing is not reading
# --------------------------------------------------------------------------


@pytest.mark.parametrize("call", ("incident", "postmortem", "approve"))
@pytest.mark.parametrize("body", ({}, None))
async def test_write_permission_without_read_returns_no_content(app, api, call, body) -> None:
    writer = await _person(app, ())
    role = await _role(app, ("incident:write", "postmortem:write", "postmortem:approve"))
    await _set_directly(app, writer, "b", role)
    tag = f"ZB{uuid.uuid4().hex[:6]}"
    incident = await _incident(app, "b", f"{tag}-INCIDENT-END")
    postmortem = (await _fetch(
        app.database,
        "INSERT INTO postmortems (organization_id, incident_id, status, root_cause, action_items, "
        "generated_by) VALUES ($1,$2,'draft',$3,'[]'::jsonb,'user:x') RETURNING id",
        app.world.org["one"], incident, f"{tag}-ROOTCAUSE-END",
    ))[0]["id"]
    if call == "incident":
        patch = {} if body == {} else {"severity": "low"}
        response = await api(writer, "PATCH", f"/incidents/{incident}", json=patch)
    elif call == "postmortem":
        patch = {} if body == {} else {"root_cause": "replaced"}
        response = await api(writer, "PATCH", f"/postmortems/{postmortem}", json=patch)
    else:
        response = await api(writer, "POST", f"/postmortems/{postmortem}/approve")
    assert response.status_code == 403, f"{response.status_code} {response.text}"
    assert not markers(response.text)
    row = (await _fetch(
        app.database, "SELECT status, root_cause FROM postmortems WHERE id=$1", postmortem
    ))[0]
    assert (row["status"], row["root_cause"]) == ("draft", f"{tag}-ROOTCAUSE-END")


async def test_write_with_read_still_works(app, api) -> None:
    editor = await _person(app, READER)
    incident = await _incident(app, "b", "host")
    response = await api(editor, "PATCH", f"/incidents/{incident}", json={"severity": "low"})
    assert response.status_code == 200, response.text


# --------------------------------------------------------------------------
# report mode
# --------------------------------------------------------------------------


async def _report_run(app, api, monkeypatch, mode):
    lines: list[tuple[str, dict]] = []
    for level in ("info", "warning"):
        monkeypatch.setattr(
            store_module.logger, level, lambda event, **fields: lines.append((event, fields))
        )
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
    outputs = {}

    async def run(session, actor):
        filters = await agent_access.search_filters(session, actor)
        store = PgVectorStore()
        return {
            "search": await store.search(session, "documentation", list(EMBEDDING), filters, 100),
            "search_all": await store.search_all(session, list(EMBEDDING), filters, 100),
            "lexical_search": await store.lexical_search(
                session, "documentation", QUERY, filters, 100
            ),
            "lexical_search_all": await store.lexical_search_all(session, QUERY, filters, 100),
        }

    async with app.scope() as session:
        from app.core.users import service as users_service

        actor = await users_service.resolve_identity(session, api.who.id, app.world.org["one"])
        outputs = await run(session, actor)
    return outputs, lines


@pytest.fixture()
async def reporting(app, api):
    """A reader with knowledge:read on nothing but project A, and documents
    that enforcement would remove for four different reasons."""
    reader = await _person(app, ())
    await _set_directly(app, reader, "a", await _role(app, ("knowledge:read",)))
    tag = f"ZB{uuid.uuid4().hex[:6]}"
    planted = {}
    for key, project, extra in (
        ("ALLOWED", "a", {}),
        ("OTHERPROJECT", "b", {}),
        ("UNATTRIBUTED", "a", {"acl": None}),
        ("UNKNOWNCODE", "a", {"acl": "system:unknown"}),
        ("MISMATCH", "a", {"chunk_project": "b"}),
    ):
        planted[key] = await _document(
            app, project, f"{tag}-{key}TITLE-END", f"{tag}-{key}-END", **extra
        )
    api.who = reader
    return tag, planted


def _contents(rows) -> str:
    return " ".join(row.content for row in rows)


async def test_report_mode_returns_exactly_what_off_returns(app, api, monkeypatch, reporting) -> None:
    tag, _ = reporting
    off, _lines = await _report_run(app, api, monkeypatch, "off")
    report, _lines = await _report_run(app, api, monkeypatch, "report")
    for path in off:
        assert {r.chunk_id for r in off[path]} == {r.chunk_id for r in report[path]}, path
    # so report mode protects nothing that enforcement would: say so in a test
    assert f"{tag}-OTHERPROJECT-END" in _contents(report["search_all"])


async def test_report_counts_every_reason_enforcement_would_remove(
    app, api, monkeypatch, reporting
) -> None:
    report, lines = await _report_run(app, api, monkeypatch, "report")
    enforced, _lines = await _report_run(app, api, monkeypatch, "enforce")
    counted = {
        fields["path"]: fields for event, fields in lines if event == "retrieval_access_report"
    }
    assert set(counted) == set(report)
    for path, rows in report.items():
        permitted = {r.chunk_id for r in enforced[path]}
        expected = sum(1 for r in rows if r.chunk_id not in permitted)
        assert expected > 0, path
        assert counted[path]["returned"] == len(rows), path
        assert counted[path]["would_remove"] == expected, f"{path}: {counted[path]}"


async def test_report_logs_hold_counts_and_no_content(app, api, monkeypatch, reporting) -> None:
    tag, planted = reporting
    _outputs, lines = await _report_run(app, api, monkeypatch, "report")
    reports = [fields for event, fields in lines if event == "retrieval_access_report"]
    assert reports
    for fields in reports:
        assert set(fields) == {
            "organization_id", "path", "collection", "returned", "would_remove"
        }
    text = json.dumps(lines, default=str)
    assert tag not in text
    assert not [d for d in planted.values() if str(d) in text]


async def test_a_failing_report_never_changes_the_search(app, api, monkeypatch, reporting) -> None:
    expected, _lines = await _report_run(app, api, monkeypatch, "report")

    def broken(filters):
        raise RuntimeError("boom ZBsecret")

    monkeypatch.setattr(store_module, "_grant_clause", broken)
    outputs, lines = await _report_run(app, api, monkeypatch, "report")
    for path in expected:
        assert {r.chunk_id for r in outputs[path]} == {r.chunk_id for r in expected[path]}
    failures = [fields for event, fields in lines if event == "retrieval_access_report_failed"]
    assert failures and all(f == {"error_type": "RuntimeError"} for f in failures)
