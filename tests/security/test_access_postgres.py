"""P1 and P2 access rules, end to end on REAL Postgres (see `world.py` for what is
real and what is faked). Each test states the required behaviour; all of them
were run against the unfixed code first.

Skipped unless `EKIP_TEST_POSTGRES_URL` (local superuser) and
`EKIP_APP_ROLE_PASSWORD` are set.
"""

from __future__ import annotations

import json
import uuid

import httpx
import pytest

from app.shared.config.settings import get_settings

from app.agents import service as agents_service
from app.agents.retrieval.node import make_retrieval_agent_node
from app.agents.graph import GraphState
from app.api.deps import get_db_session
from app.api.main import create_app
from app.core.auth import service as auth_service
from app.core.exceptions import NotFoundError, PermissionDeniedError, ValidationError
from app.core.incidents import service as incidents
from app.core.incidents.schemas import IncidentCreate, IncidentFilter
from app.core.knowledge import service as knowledge
from app.core.knowledge.schemas import DocumentProposalCreate
from app.core.memory import service as memory
from app.core.memory.schemas import MemoryCreate
from app.core.users import service as users_service
from app.database.session import set_tenant_context
from app.shared.schemas import EvidenceItem, InvestigationResult, RootCauseHypothesis
from tests.database.test_roles_migration_postgres import _fetch, pytestmark  # noqa: F401
from tests.security.world import (
    A_MARKERS,
    B_MARKERS,
    ORPHAN_MARKER,
    OTHER_ORG_MARKER,
    QUERY,
)

NO_B_ACCESS = ["a_only", "restricted_b", "restricted_b_partial", "nobody", "outsider"]


def assert_no(markers, payload, who="") -> None:
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    leaked = [marker for marker in markers if marker in text]
    assert not leaked, f"{who} received restricted content: {leaked}"


def dump(models) -> str:
    return json.dumps([m.model_dump(mode="json") for m in models])


# --------------------------------------------------------------------------
# P1: project permission handling
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("who", "readable"),
    [
        ("everyone", {"a", "b"}),
        ("a_only", {"a"}),
        ("restricted_b", {"a"}),
        ("restricted_b_partial", {"a"}),
        ("multi", {"a", "b"}),
        ("nobody", set()),
    ],
)
async def test_effective_incident_access_per_project(app, who, readable) -> None:
    actor = await app.identity(who)
    got = {
        key for key in ("a", "b")
        if actor.has_permission("incident:read", project_id=app.world.project[key])
    }
    assert got == readable
    for key in ("a", "b"):
        if key in readable:
            await app.call(who, incidents.get_incident, app.org_of(who), app.world.incident[key])
        else:
            with pytest.raises(PermissionDeniedError):
                await app.call(who, incidents.get_incident, app.org_of(who), app.world.incident[key])


async def test_a_deny_all_override_is_kept_as_an_empty_set(app) -> None:
    actor = await app.identity("restricted_b")
    assert actor.project_permissions[app.world.project["b"]] == frozenset()
    assert not actor.has_permission("postmortem:write", project_id=app.world.project["b"])
    assert actor.has_permission("postmortem:write", project_id=app.world.project["a"])


@pytest.mark.parametrize(
    ("who", "projects"),
    [
        ("everyone", {"a", "b"}),
        ("a_only", {"a"}),
        ("restricted_b", {"a"}),
        ("restricted_b_partial", {"a"}),
        ("multi", {"a", "b"}),
    ],
)
async def test_incident_list_is_exactly_the_permitted_projects(app, who, projects) -> None:
    rows = await app.call(who, incidents.list_incidents, app.org_of(who), IncidentFilter(limit=200))
    seen = {key for key, pid in app.world.project.items() if pid in {r.project_id for r in rows}}
    assert seen == projects


async def test_incident_list_is_refused_without_any_incident_permission(app) -> None:
    with pytest.raises(PermissionDeniedError):
        await app.call("nobody", incidents.list_incidents, app.org_of("nobody"), IncidentFilter())


async def test_deny_all_membership_grants_no_project_memory(app) -> None:
    with pytest.raises(PermissionDeniedError):
        await app.call(
            "restricted_b", memory.create_memory,
            MemoryCreate(scope="project", project_id=app.world.project["b"],
                         memory_type="fact", content="x"),
        )
    actor = await app.identity("restricted_b")
    assert app.world.project["b"] not in memory._allowed_project_ids(actor)


async def test_deny_all_user_is_not_an_assignable_owner(app) -> None:
    async with app.scope() as session:
        await set_tenant_context(session, app.world.org["one"])
        assert await users_service.get_assignable_member(
            session, app.world.org["one"], app.world.user["restricted_b"], app.world.project["b"]
        ) is None


@pytest.mark.parametrize("project", ["other-organization", "unknown"])
async def test_incident_cannot_be_created_in_a_foreign_project(app, project) -> None:
    project_id = app.world.project["c"] if project == "other-organization" else uuid.uuid4()
    with pytest.raises(ValidationError) as invalid:
        await app.call(
            "everyone", incidents.create_incident, app.world.org["one"],
            IncidentCreate(title="t", description="d", severity="low", project_id=project_id),
        )
    assert invalid.value.error_code == "project.not_in_organization"
    rows = await _fetch(
        app.database,
        "SELECT count(*) FROM incidents i JOIN projects p ON p.id = i.project_id "
        "WHERE p.organization_id <> i.organization_id",
    )
    assert rows[0][0] == 0


@pytest.mark.parametrize("project", ["other-organization", "unknown"])
async def test_document_cannot_be_proposed_into_a_foreign_project(app, project) -> None:
    project_id = app.world.project["c"] if project == "other-organization" else uuid.uuid4()
    with pytest.raises(ValidationError) as invalid:
        await app.call(
            "everyone", knowledge.propose_document, app.world.org["one"],
            DocumentProposalCreate(title="t", content="c", project_id=project_id),
        )
    assert invalid.value.error_code == "project.not_in_organization"


@pytest.mark.parametrize(("who", "incident"), [("restricted_b", "b"), ("everyone", "c"), ("nobody", "a")])
async def test_a_proposal_cannot_link_an_incident_the_author_cannot_read(app, who, incident) -> None:
    with pytest.raises((PermissionDeniedError, NotFoundError)):
        await app.call(
            who, knowledge.propose_document, app.org_of(who),
            DocumentProposalCreate(title="t", content="c",
                                   source_incident_id=app.world.incident[incident]),
        )


async def test_an_incident_linked_proposal_belongs_to_the_incidents_project(app) -> None:
    document = await app.call(
        "everyone", knowledge.propose_document, app.world.org["one"],
        DocumentProposalCreate(title="t", content="c", source_incident_id=app.world.incident["b"]),
    )
    assert document.project_id == app.world.project["b"]
    with pytest.raises(ValidationError):
        await app.call(
            "everyone", knowledge.propose_document, app.world.org["one"],
            DocumentProposalCreate(title="t", content="c", project_id=app.world.project["a"],
                                   source_incident_id=app.world.incident["b"]),
        )


async def test_postmortem_trigger_checks_permission_before_revealing_state(app) -> None:
    await _fetch(app.database, "UPDATE incidents SET status='open' WHERE id=$1", app.world.incident["b"])
    try:
        with pytest.raises(PermissionDeniedError):
            await app.call(
                "restricted_b", incidents.trigger_postmortem_generation,
                app.world.org["one"], app.world.incident["b"],
            )
    finally:
        await _fetch(app.database, "UPDATE incidents SET status='closed' WHERE id=$1", app.world.incident["b"])


# --------------------------------------------------------------------------
# P2: incident-derived information in search and agents
# --------------------------------------------------------------------------


@pytest.mark.parametrize("who", NO_B_ACCESS)
async def test_similar_incidents_never_return_an_unreadable_incident(app, who) -> None:
    results = dump(await app.call(
        who, lambda s, a: agents_service.search_similar_incidents(s, QUERY, a, top_k=50)
    ))
    assert_no(B_MARKERS + (ORPHAN_MARKER,), results, who)
    if who != "outsider":
        assert_no((OTHER_ORG_MARKER,), results, who)
    assert ("CANARY-A-INCIDENT" in results) == (who in ("a_only", "restricted_b", "restricted_b_partial"))
    if who == "outsider":
        assert OTHER_ORG_MARKER in results
        assert_no(A_MARKERS, results, who)


@pytest.mark.parametrize("who", ["everyone", "multi"])
async def test_similar_incidents_still_return_everything_permitted(app, who) -> None:
    results = dump(await app.call(
        who, lambda s, a: agents_service.search_similar_incidents(s, QUERY, a, top_k=50)
    ))
    assert "CANARY-A-INCIDENT" in results and "CANARY-B-INCIDENT" in results
    assert_no((ORPHAN_MARKER, OTHER_ORG_MARKER), results, who)  # unattributable stays hidden


async def test_restricted_results_do_not_crowd_out_permitted_ones(app) -> None:
    """The restriction is applied inside the query, not after the limit."""
    results = await app.call(
        "a_only", lambda s, a: agents_service.search_similar_incidents(s, QUERY, a, top_k=1)
    )
    assert len(results) == 1 and "CANARY-A-INCIDENT" in results[0].content


@pytest.mark.parametrize("who", NO_B_ACCESS)
@pytest.mark.parametrize("collection", [None, "documentation"])
async def test_recent_changes_hide_unreadable_incident_documents(app, who, collection) -> None:
    results = dump(await app.call(
        who,
        lambda s, a: agents_service.search_recent_changes(s, QUERY, a, top_k=50, collection=collection),
    ))
    assert_no(B_MARKERS, results, who)


async def test_recent_changes_keep_permitted_incident_documents(app) -> None:
    results = dump(await app.call(
        "a_only", lambda s, a: agents_service.search_recent_changes(s, QUERY, a, top_k=50)
    ))
    assert "CANARY-A-ROOTCAUSE" in results and "CANARY-A-LINKEDDOC" in results


@pytest.mark.parametrize("who", ["a_only", "restricted_b", "restricted_b_partial", "nobody"])
async def test_recent_postmortems_follow_incident_permission(app, who) -> None:
    rows = await app.call(who, incidents.list_recent_postmortems, app.org_of(who), limit=20)
    assert_no(B_MARKERS, dump(rows), who)
    assert bool(rows) == (who != "nobody")


@pytest.mark.parametrize("who", ["a_only", "restricted_b", "nobody"])
async def test_ask_sends_no_restricted_incident_text_to_the_model(app, who) -> None:
    response = await app.call(who, lambda s, a: agents_service.answer_question(s, QUERY, None, a))
    assert_no(B_MARKERS, response.model_dump(mode="json"), who)
    assert_no(B_MARKERS + (ORPHAN_MARKER,), app.llm.everything, f"{who} (prompts)")


async def test_historical_similarity_ignores_unreadable_incidents(app) -> None:
    async def signals(who):
        async def run(session, actor):
            node = make_retrieval_agent_node(session, app.llm)
            state = GraphState(query=QUERY, actor=actor, incident_id=app.world.incident["current"])
            return (await node(state))["confidence_signals"]

        return await app.call(who, run)

    await _fetch(app.database, "UPDATE documents SET deleted_at=now() WHERE id=$1", app.world.document["incident-a"])
    try:
        # the only other attributable incident in the index belongs to project B
        assert "historical_similarity" in await signals("everyone")
        assert "historical_similarity" not in await signals("a_only")
    finally:
        await _fetch(app.database, "UPDATE documents SET deleted_at=NULL WHERE id=$1", app.world.document["incident-a"])


async def _stored_investigations(app, incident_id) -> str:
    rows = await _fetch(
        app.database,
        "SELECT event_data::text FROM incident_timeline WHERE incident_id=$1 AND event_type='investigation' "
        "AND actor <> 'user:x'",
        incident_id,
    )
    return "\n".join(row[0] for row in rows)


@pytest.mark.parametrize("who", ["everyone", "a_only", "restricted_b"])
async def test_an_incident_investigation_uses_only_its_own_projects_incidents(app, who) -> None:
    """Even someone allowed to read project B: the result is stored on a project-A
    incident, whose readers may not be."""
    response = await app.call(
        who, lambda s, a: agents_service.triage_incident(s, app.world.incident["current"], a)
    )
    body = response.model_dump(mode="json")
    stored = await _stored_investigations(app, app.world.incident["current"])
    assert stored, "the investigation was not recorded"
    for label, payload in (("response", body), ("prompts", app.llm.everything), ("timeline", stored)):
        assert_no(B_MARKERS + (ORPHAN_MARKER,), payload, f"{who} {label}")
    assert "CANARY-A-ROOTCAUSE" in app.llm.everything  # same-project precedent is still used


async def test_ask_about_an_incident_cannot_store_foreign_incident_text(app) -> None:
    await app.call(
        "everyone",
        lambda s, a: agents_service.answer_question(s, "why " + QUERY, app.world.incident["current"], a),
    )
    assert_no(B_MARKERS, await _stored_investigations(app, app.world.incident["current"]), "timeline")


async def test_recording_an_investigation_strips_foreign_incident_evidence(app) -> None:
    """The write boundary enforces the rule itself, whatever the caller gathered."""
    foreign = EvidenceItem(
        source="runbook", reference="chunk:foreign", summary="CANARY-B-ROOTCAUSE",
        retrieved_at="2026-01-01T00:00:00Z", metadata={"incident_id": str(app.world.incident["b"])},
    )
    own = EvidenceItem(
        source="runbook", reference="chunk:own", summary="CANARY-A-ROOTCAUSE",
        retrieved_at="2026-01-01T00:00:00Z", metadata={"incident_id": str(app.world.incident["a"])},
    )
    investigation = InvestigationResult(
        evidence=[own, foreign],
        hypotheses=[RootCauseHypothesis(description="CANARY-B-ROOTCAUSE guess", confidence=0.5,
                                        supporting_evidence_ids=["chunk:foreign"])],
        suggested_owner_team="CANARY-B-ROOTCAUSE team",
        suggested_next_steps=["CANARY-B-ROOTCAUSE step"],
        critique_issues=["CANARY-B-ROOTCAUSE issue"],
    )
    entry = await app.call(
        "everyone", incidents.record_investigation_result,
        app.world.org["one"], app.world.incident["current"], investigation,
    )
    stored = json.dumps(entry.event_data)
    assert_no(B_MARKERS, stored, "stored entry")
    assert "CANARY-A-ROOTCAUSE" in stored


@pytest.mark.parametrize("who", ["a_only", "restricted_b", "restricted_b_partial"])
async def test_reading_an_old_timeline_hides_restricted_evidence_and_what_it_produced(app, who) -> None:
    entries = await app.call(who, incidents.get_timeline, app.org_of(who), app.world.incident["current"])
    assert_no(B_MARKERS, dump(entries), who)
    assert "CANARY-A-ROOTCAUSE" in dump(entries)


async def test_reading_an_old_timeline_is_unchanged_for_a_fully_permitted_reader(app) -> None:
    entries = await app.call("everyone", incidents.get_timeline, app.world.org["one"], app.world.incident["current"])
    assert "CANARY-B-TIMELINE hypothesis" in dump(entries)


@pytest.mark.parametrize("who", ["everyone", "restricted_b"])
async def test_foreign_evidence_never_enters_a_postmortem(app, who) -> None:
    incident_id = app.world.incident["current"]
    await app.call(who, lambda s, a: agents_service.generate_postmortem(s, incident_id, a))
    assert app.llm.prompts, "the model was not called"
    assert_no(B_MARKERS, app.llm.everything, f"{who} (postmortem prompts)")


# --------------------------------------------------------------------------
# P2: REST and MCP
# --------------------------------------------------------------------------


def _token(app, who, **claims) -> str:
    token, _issued, _expires = auth_service._issue_access_token(
        app.world.user[who], app.org_of(who), **claims
    )
    return token


@pytest.fixture()
async def http(app):
    api = create_app()

    async def session_dependency():
        async with app.scope() as session:
            yield session

    api.dependency_overrides[get_db_session] = session_dependency

    async def request(who, method, path, **kwargs):
        transport = httpx.ASGITransport(app=api)
        async with httpx.AsyncClient(transport=transport, base_url="http://ekip.test") as client:
            return await client.request(
                method, path, headers={"Authorization": f"Bearer {_token(app, who)}"}, **kwargs
            )

    return request


@pytest.mark.parametrize("who", ["a_only", "restricted_b", "nobody"])
async def test_rest_paths_expose_no_restricted_incident_content(app, http, who) -> None:
    current, b = app.world.incident["current"], app.world.incident["b"]
    calls = [
        ("GET", "/incidents?limit=200", None),
        ("GET", f"/incidents/{b}", None),
        ("GET", f"/incidents/{b}/timeline", None),
        ("GET", f"/incidents/{b}/postmortem", None),
        ("GET", f"/postmortems/{app.world.postmortem['b']}", None),
        ("GET", f"/incidents/{current}/timeline", None),
        ("POST", "/search/similar-incidents", {"description": QUERY, "top_k": 50}),
        ("POST", "/search/recent-changes", {"query": QUERY, "top_k": 50}),
        ("POST", "/ask", {"query": QUERY}),
        ("POST", f"/incidents/{current}/investigate", None),
        ("POST", f"/incidents/{b}/investigate", None),
    ]
    for method, path, body in calls:
        response = await http(who, method, path, json=body)
        assert response.status_code < 500, f"{method} {path}: {response.status_code} {response.text[:300]}"
        assert_no(B_MARKERS, response.text, f"{who} {method} {path}")
    assert_no(B_MARKERS, app.llm.everything, f"{who} (prompts)")


async def test_rest_rejects_a_foreign_project(app, http) -> None:
    for path, body in (
        ("/incidents", {"title": "t", "description": "d", "severity": "low"}),
        ("/knowledge", {"title": "t", "content": "c"}),
    ):
        response = await http(
            "everyone", "POST", path, json={**body, "project_id": str(app.world.project["c"])}
        )
        assert response.status_code == 400, response.text
        assert response.json()["error_code"] == "project.not_in_organization"


@pytest.mark.parametrize("who", ["a_only", "restricted_b", "nobody"])
async def test_mcp_tools_expose_no_restricted_incident_content(app, monkeypatch, who) -> None:
    from app.mcp import servers
    from app.mcp.oauth.constants import MCP_SCOPE, mcp_resource_identifier
    from app.mcp.tools import (
        ask_question as ask_tool,
        investigate_incident as investigate_tool,
        search_recent_changes as changes_tool,
        search_similar_incidents as similar_tool,
    )

    resource = mcp_resource_identifier()
    token = _token(app, who, scope=MCP_SCOPE, audience=resource, issuer=resource)
    monkeypatch.setattr(servers.server, "session_factory", app.scope)
    monkeypatch.setattr(servers.server, "set_tenant_context", set_tenant_context)
    for module in (ask_tool, investigate_tool, changes_tool, similar_tool):
        monkeypatch.setattr(module, "extract_bearer_token", lambda ctx: token)

    outputs = [
        await similar_tool.search_similar_incidents(QUERY, None),
        await changes_tool.search_recent_changes(QUERY, None),
        await ask_tool.ask_question(QUERY, None),
    ]
    try:
        outputs.append(await investigate_tool.investigate_incident(str(app.world.incident["current"]), None))
    except PermissionDeniedError:
        assert who == "nobody"
    with pytest.raises(PermissionDeniedError):
        await investigate_tool.investigate_incident(str(app.world.incident["b"]), None)
    assert_no(B_MARKERS, outputs, f"{who} (MCP)")
    assert_no(B_MARKERS, app.llm.everything, f"{who} (MCP prompts)")


# --------------------------------------------------------------------------
# known open findings, owned by later phases -- these must start passing then
# --------------------------------------------------------------------------


async def test_general_content_of_a_restricted_project_is_hidden(app, monkeypatch) -> None:
    """Closed in P6, once enforcement is on (full matrix: `test_enforcement_postgres.py`)."""
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", "enforce")
    results = dump(await app.call(
        "restricted_b", lambda s, a: agents_service.search_recent_changes(s, QUERY, a, top_k=50)
    ))
    assert "CANARY-B-GENERAL" not in results


async def test_an_incident_linked_document_needs_incident_access_to_open(app) -> None:
    """Closed in P7 (full matrix: `test_direct_reads_postgres.py`)."""
    with pytest.raises((PermissionDeniedError, NotFoundError)):
        await app.call(
            "restricted_b", knowledge.get_document,
            app.world.org["one"], app.world.document["linked-b"],
        )
