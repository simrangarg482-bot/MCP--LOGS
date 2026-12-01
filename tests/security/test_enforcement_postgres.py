"""P6 on real PostgreSQL: with enforcement on, every search query returns exactly
what the caller may read -- no more (leakage) and no less (over-blocking) -- as
`ekip_app`, through dense, lexical, all-collection and exact-fallback paths, and
through the agents, REST and MCP.

The world's older documents are first brought up to date by the real
reconciliation (P5), then general content is planted in every project.
"""

from __future__ import annotations

import math
import random
import re
import time
import uuid

import pytest
from sqlalchemy import true

from app.agents import access as agent_access
from app.agents import service as agents_service
from app.core.tenancy import service as tenancy
from app.ingestion import reconcile
from app.retrieval.pgvector import store as store_module
from app.retrieval.pgvector.store import PgVectorStore
from app.shared.config.settings import get_settings
from app.shared.schemas import Identity
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.test_access_postgres import _token, http  # noqa: F401  (fixture)
from tests.security.world import EMBEDDING, QUERY

_VECTOR = "[" + ",".join(f"{value:.8f}" for value in EMBEDDING) + "]"
COLLECTIONS = ("documentation", "code", "conversations", "incidents")
GENERAL = ("documentation", "code", "conversations")
ALL = {"default", "a", "b"}

#: who -> (projects with knowledge:read, projects with incident:read)
SCOPES: dict[str, tuple[set[str], set[str]]] = {
    "everyone": (ALL, ALL),
    "a_only": (ALL, {"a"}),
    "restricted_b": ({"default", "a"}, {"default", "a"}),
    "restricted_b_partial": (ALL, {"default", "a"}),
    "multi": (ALL, {"a", "b"}),
    "nobody": (ALL, set()),
    "incident_only": (set(), ALL),
    "knows_a": ({"a"}, set()),
    "outsider": ({"c"}, {"c"}),
}


def _marker(project: str, collection: str) -> str:
    return f"KN-{project.upper()}-{collection.upper()}-END"


def expected(who: str, collections=COLLECTIONS) -> set[str]:
    knowledge, incident = SCOPES[who]
    markers = {_marker(p, c) for p in knowledge for c in collections if c in GENERAL}
    for project in incident & {"a", "b"}:
        upper = project.upper()
        if "incidents" in collections:
            markers.add(f"CANARY-{upper}-INCIDENT")
        if "documentation" in collections:
            markers |= {f"CANARY-{upper}-ROOTCAUSE", f"CANARY-{upper}-LINKEDDOC"}
    if "c" in incident and "incidents" in collections:
        markers.add("CANARY-C-INCIDENT")
    return markers


def found(results) -> set[str]:
    text = " ".join(r.content for r in results)
    return set(re.findall(r"(?:KN-[A-Z0-9-]+-END|CANARY-[A-Z0-9-]+)", text))


@pytest.fixture()
async def enforced(app, monkeypatch):
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", "enforce")
    if not await _fetch(app.database, "SELECT 1 FROM documents WHERE source='seeded' LIMIT 1"):
        for org in ("one", "two"):
            await reconcile.reconcile_organization(app.scope, app.world.org[org], apply=True)

        async def plant(project, collection, marker, acl="knowledge:read", chunk_project=None):
            org = "two" if project == "c" else "one"
            document = (await _fetch(
                app.database,
                "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
                "title, status, version, acl_permission_code) VALUES ($1,$2,'seeded',$3,$3,$3,'published',1,$4) "
                "RETURNING id",
                app.world.org[org], app.world.project[project], marker, acl,
            ))[0]["id"]
            await _exec(
                app.database,
                f"INSERT INTO {collection}_chunks (organization_id, project_id, document_id, chunk_index, "
                "content, embedding, source_offset_start, source_offset_end, acl_permission_code) "
                "VALUES ($1,$2,$3,0,$4,$5::vector,0,5,$6)",
                app.world.org[org], app.world.project[chunk_project or project], document,
                f"{QUERY} {marker}", _VECTOR, acl,
            )

        for project in ("default", "a", "b", "c"):
            for collection in GENERAL:
                await plant(project, collection, _marker(project, collection))
        # none of these may be returned to anyone under enforcement
        await plant("a", "documentation", "KN-NOCODE-END", acl=None)
        await plant("a", "documentation", "KN-QUARANTINED-END", acl="system:quarantined")
        await plant("a", "documentation", "KN-UNKNOWNCODE-END", acl="system:unknown")
        await plant("a", "documentation", "KN-MISMATCH-END", chunk_project="b")
    return app


async def _run(app, who, method, top_k=100, collection=None):
    async def run(session, actor):
        filters = await agent_access.search_filters(session, actor, permission_codes=actor.permissions)
        store = PgVectorStore()
        if method == "search":
            return await store.search(session, collection, list(EMBEDDING), filters, top_k)
        if method == "lexical_search":
            return await store.lexical_search(session, collection, QUERY, filters, top_k)
        if method == "search_all":
            return await store.search_all(session, list(EMBEDDING), filters, top_k)
        return await store.lexical_search_all(session, QUERY, filters, top_k)

    return await app.call(who, run)


@pytest.mark.parametrize("who", list(SCOPES))
async def test_every_query_returns_exactly_what_may_be_read(enforced, who) -> None:
    for method in ("search", "lexical_search"):
        for collection in COLLECTIONS:
            results = await _run(enforced, who, method, collection=collection)
            assert found(results) == expected(who, (collection,)), f"{who} {method} {collection}"
    for method in ("search_all", "lexical_search_all"):
        results = await _run(enforced, who, method)
        assert found(results) == expected(who, GENERAL), f"{who} {method}"


@pytest.mark.parametrize("who", ["knows_a", "restricted_b"])
async def test_restricted_content_cannot_crowd_out_permitted_results(enforced, who) -> None:
    """top_k=1, so the approximate pass fills up and no exact fallback rescues it."""
    for method in ("search", "lexical_search", "search_all", "lexical_search_all"):
        results = await _run(enforced, who, method, top_k=1, collection="documentation")
        assert len(results) == 1 and found(results) <= expected(who), method


async def test_negative_control_a_removed_grant_check_is_detected(enforced, monkeypatch) -> None:
    monkeypatch.setattr(store_module, "_grant_clause", lambda filters: true())
    results = await _run(enforced, "knows_a", "search_all")
    assert found(results) - expected("knows_a", GENERAL), "this suite would not notice a leak"


async def test_an_identity_with_no_grants_gets_nothing_without_querying(enforced) -> None:
    async with enforced.scope() as session:
        agent = Identity.for_agent("someone", enforced.world.org["one"])
        filters = await agent_access.search_filters(session, agent)
        store = PgVectorStore()
        assert filters.grants == ()
        assert await store.search(None, "documentation", list(EMBEDDING), filters, 5) == []
        assert await store.lexical_search(None, "documentation", QUERY, filters, 5) == []
        assert await store.search_all(None, list(EMBEDDING), filters, 5) == []
        assert await store.lexical_search_all(None, QUERY, filters, 5) == []


async def test_system_jobs_see_every_project_but_never_quarantine(enforced) -> None:
    async with enforced.scope() as session:
        await tenancy.set_tenant_context(session, enforced.world.org["one"])
        filters = await agent_access.all_projects_filters(session, enforced.world.org["one"])
        results = await PgVectorStore().search_all(session, list(EMBEDDING), filters, 100)
    assert found(results) >= {_marker(p, "code") for p in ALL}
    assert not found(results) & {"KN-QUARANTINED-END", "KN-NOCODE-END", "KN-UNKNOWNCODE-END", _marker("c", "code")}


async def test_revocation_applies_to_the_next_search(enforced) -> None:
    assert found(await _run(enforced, "knows_a", "search_all"))
    revoke = (
        "DELETE FROM role_permissions rp USING roles r, permissions p WHERE rp.role_id=r.id "
        "AND rp.permission_id=p.id AND r.name='knows_a-a' AND p.code='knowledge:read'"
    )
    await _exec(enforced.database, revoke)
    try:
        assert await _run(enforced, "knows_a", "search_all") == []
    finally:
        await _exec(
            enforced.database,
            "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
            "WHERE r.name='knows_a-a' AND p.code='knowledge:read'",
        )


async def test_off_keeps_the_old_behaviour_and_report_only_measures(enforced, monkeypatch) -> None:
    lines: list[dict] = []
    monkeypatch.setattr(
        store_module.logger, "info", lambda event, **fields: lines.append({"event": event, **fields})
    )
    outputs = {}
    for mode in ("off", "report"):
        monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
        outputs[mode] = found(await _run(enforced, "knows_a", "search_all"))

    assert outputs["off"] == outputs["report"]
    assert _marker("b", "code") in outputs["off"] and "KN-QUARANTINED-END" not in outputs["off"]
    assert not outputs["off"] & {"CANARY-B-ROOTCAUSE", "CANARY-A-ROOTCAUSE"}  # incident rule is always on
    [report] = [line for line in lines if line["event"] == "retrieval_access_report"]
    assert report["would_remove"] > 0 and report["returned"] >= report["would_remove"]
    assert "KN-" not in str(lines)  # counts only


def _forbidden(who: str) -> set[str]:
    everything = {_marker(p, c) for p in ("default", "a", "b", "c") for c in GENERAL}
    everything |= {f"CANARY-{p}-{kind}" for p in "AB" for kind in ("INCIDENT", "ROOTCAUSE", "LINKEDDOC")}
    everything |= {"KN-QUARANTINED-END", "KN-NOCODE-END", "KN-UNKNOWNCODE-END", "KN-MISMATCH-END", "CANARY-ORPHAN"}
    return everything - expected(who)


@pytest.mark.parametrize("who", ["knows_a", "restricted_b", "incident_only", "nobody"])
async def test_agents_and_rest_never_expose_or_prompt_with_restricted_content(enforced, http, who) -> None:  # noqa: F811
    calls = [
        ("POST", "/search/similar-incidents", {"description": QUERY, "top_k": 100}),
        ("POST", "/search/recent-changes", {"query": QUERY, "top_k": 100}),
        ("POST", "/ask", {"query": QUERY}),
        ("POST", f"/incidents/{enforced.world.incident['current']}/investigate", None),
    ]
    for method, path, body in calls:
        response = await http(who, method, path, json=body)
        assert response.status_code < 500, f"{path}: {response.text[:300]}"
        leaked = [m for m in _forbidden(who) if m in response.text]
        assert not leaked, f"{who} {path}: {leaked}"
    leaked = [m for m in _forbidden(who) if m in enforced.llm.everything]
    assert not leaked, f"{who} prompts: {leaked}"
    # and permitted content still reaches the model
    if expected(who):
        assert any(m in enforced.llm.everything for m in expected(who)), who


async def test_mcp_search_tools_are_enforced(enforced, monkeypatch) -> None:
    from app.database.session import set_tenant_context
    from app.mcp import servers
    from app.mcp.oauth.constants import MCP_SCOPE, mcp_resource_identifier
    from app.mcp.tools import ask_question, search_recent_changes, search_similar_incidents

    resource = mcp_resource_identifier()
    token = _token(enforced, "knows_a", scope=MCP_SCOPE, audience=resource, issuer=resource)
    monkeypatch.setattr(servers.server, "session_factory", enforced.scope)
    monkeypatch.setattr(servers.server, "set_tenant_context", set_tenant_context)
    for module in (ask_question, search_recent_changes, search_similar_incidents):
        monkeypatch.setattr(module, "extract_bearer_token", lambda ctx: token)
    outputs = str([
        await search_recent_changes.search_recent_changes(QUERY, None),
        await search_similar_incidents.search_similar_incidents(QUERY, None),
        await ask_question.ask_question(QUERY, None),
    ]) + enforced.llm.everything
    assert not [m for m in _forbidden("knows_a") if m in outputs]


@pytest.mark.parametrize("who,included", [("everyone", True), ("incident_only", False)])
async def test_live_lookups_need_knowledge_access_too(enforced, who, included) -> None:
    if not await _fetch(enforced.database, "SELECT 1 FROM connector_configs WHERE source='github'"):
        await _exec(
            enforced.database,
            "INSERT INTO connector_configs (organization_id, source, credential_ref, config, status) "
            "VALUES ($1,'github','unreadable','{}','active')", enforced.world.org["one"],
        )
    resolution = await enforced.call(
        who,
        lambda s, a: tenancy.resolve_live_evidence_connectors(
            s, a, a.organization_id, incident_organization_id=a.organization_id,
            incident_project_id=enforced.world.project["a"], sources={"github"},
        ),
    )
    # the placeholder credential cannot be decrypted, so a permitted caller sees it skipped
    assert bool(resolution.credentials or resolution.skipped) is included


async def test_recall_is_unchanged_for_a_fully_permitted_reader_and_latency_is_recorded(
    enforced, monkeypatch, capsys
) -> None:
    """Completion gate 6. 6,000 chunks with distinct vectors, 1% of them in project A."""
    rng = random.Random(7)

    def vector() -> str:
        values = [rng.gauss(0, 1) for _ in range(384)]
        norm = math.sqrt(sum(v * v for v in values))
        return "[" + ",".join(f"{v / norm:.6f}" for v in values) + "]"

    org = enforced.world.org["one"]
    for index in range(60):
        project = "a" if index == 0 else ("b" if index % 2 else "default")
        document = (await _fetch(
            enforced.database,
            "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, status, "
            "version, acl_permission_code) VALUES ($1,$2,'bulk',$3,$3,'published',1,'knowledge:read') RETURNING id",
            org, enforced.world.project[project], f"bulk-{index}",
        ))[0]["id"]
        await _exec(
            enforced.database,
            "INSERT INTO code_chunks (organization_id, project_id, document_id, chunk_index, content, embedding, "
            "source_offset_start, source_offset_end, acl_permission_code) "
            "SELECT $1,$2,$3, n, 'bulk chunk '||n, v::vector, 0, 1, 'knowledge:read' "
            "FROM unnest($4::text[]) WITH ORDINALITY AS t(v, n)",
            org, enforced.world.project[project], document, [vector() for _ in range(100)],
        )
    await _exec(enforced.database, "ANALYZE code_chunks")
    queries = [[float(v) for v in vector()[1:-1].split(",")] for _ in range(8)]

    async def top_ids(who, mode):
        monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
        results, started = [], time.perf_counter()
        for query in queries:
            async def run(session, actor, query=query):
                filters = await agent_access.search_filters(session, actor)
                return await PgVectorStore().search(session, "code", query, filters, 10)

            rows = await enforced.call(who, run)
            results.append([r.chunk_id for r in rows])
        return results, (time.perf_counter() - started) / len(queries) * 1000

    # baseline: the same search with no access constraint at all, under the same plan
    with monkeypatch.context() as unconstrained:
        unconstrained.setattr(store_module, "_apply_access", lambda stmt, model, filters: stmt)
        base, base_ms = await top_ids("everyone", "off")
    off, off_ms = await top_ids("everyone", "off")
    on, on_ms = await top_ids("everyone", "enforce")
    restricted, restricted_ms = await top_ids("knows_a", "enforce")

    exact_sets = []
    for query in queries:
        rows = await _fetch(
            enforced.database,
            "SELECT c.id FROM code_chunks c JOIN documents d ON d.id=c.document_id WHERE c.organization_id=$1 "
            "AND d.acl_permission_code='knowledge:read' ORDER BY (c.embedding <#> $2::vector) + 0 LIMIT 10",
            org, "[" + ",".join(map(str, query)) + "]",
        )
        exact_sets.append({r["id"] for r in rows})

    def recall(results) -> float:
        return sum(len(set(r) & e) for r, e in zip(results, exact_sets)) / sum(len(e) for e in exact_sets)

    assert recall(off) >= recall(base) - 0.05
    assert recall(on) >= recall(base) - 0.05
    assert all(len(r) == 10 for r in restricted)  # a narrow scope still fills the page
    with capsys.disabled():
        print(
            f"\nRECALL unconstrained={recall(base):.3f} off={recall(off):.3f} enforce={recall(on):.3f} "
            f"| mean ms per query: unconstrained={base_ms:.1f} off={off_ms:.1f} "
            f"enforce={on_ms:.1f} narrow-scope={restricted_ms:.1f} (6000 chunks, local database)"
        )
