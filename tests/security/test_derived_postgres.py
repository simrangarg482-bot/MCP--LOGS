"""P8 on real PostgreSQL: stored and derived information is authorized for each
reader, as `ekip_app`, through REST, MCP and the agents.

Saved investigations are written by the real service (as an administrator-like
user) and then read by people who may see less. The embedding model and the
language model are fakes; every prompt is recorded.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import pytest

from app.core.incidents import evidence_report
from app.core.incidents import service as incidents
from app.core.memory import service as memory_service
from app.core.tenancy import service as tenancy
from app.ingestion import reconcile
from app.shared.config.settings import get_settings
from app.shared.schemas import EvidenceItem, InvestigationResult, RootCauseHypothesis
from app.shared.security import encrypt_secret, get_kms
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.test_access_postgres import _token, http  # noqa: F401  (fixture)
from tests.security.test_enforcement_postgres import SCOPES
from tests.security.world import EMBEDDING, QUERY

_VECTOR = "[" + ",".join(f"{value:.8f}" for value in EMBEDDING) + "]"
#: who can open an incident of project A in organization one
READS_A = [who for who, (_, incident) in SCOPES.items() if "a" in incident and who != "outsider"]


async def _grant(app, role: str, code: str) -> None:
    await _exec(
        app.database,
        f"INSERT INTO permissions (code) VALUES ('{code}') ON CONFLICT (code) DO NOTHING",
    )
    await _exec(
        app.database,
        "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
        f"WHERE r.name='{role}' AND p.code='{code}' ON CONFLICT DO NOTHING",
    )


async def _revoke(app, role: str, code: str) -> None:
    await _exec(
        app.database,
        "DELETE FROM role_permissions rp USING roles r, permissions p WHERE rp.role_id=r.id "
        f"AND rp.permission_id=p.id AND r.name='{role}' AND p.code='{code}'",
    )


async def _document(app, key: str, project: str, *, acl="knowledge:read", url=True) -> dict:
    """A published document with one searchable chunk containing `key`."""
    world = app.world
    document = (await _fetch(
        app.database,
        "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
        "title, status, version, acl_permission_code, source_url) "
        "VALUES ($1,$2,'seeded',$3,$3,$3,'published',1,$4,$5) RETURNING id",
        world.org["one"], world.project[project], key, acl,
        f"https://example.test/{key}" if url else None,
    ))[0]["id"]
    chunk = (await _fetch(
        app.database,
        "INSERT INTO documentation_chunks (organization_id, project_id, document_id, chunk_index, "
        "content, embedding, source_offset_start, source_offset_end, acl_permission_code) "
        "VALUES ($1,$2,$3,0,$4,$5::vector,0,5,$6) RETURNING id",
        world.org["one"], world.project[project], document, f"{QUERY} {key}", _VECTOR, acl,
    ))[0]["id"]
    return {"id": document, "chunk": chunk, "url": f"https://example.test/{key}", "key": key}


@pytest.fixture()
async def planted(app):
    """General documents in each project, one of them never reconciled."""
    rows = await _fetch(
        app.database,
        "SELECT d.id, c.id AS chunk, d.external_id AS key, d.source_url AS url FROM documents d "
        "JOIN documentation_chunks c ON c.document_id=d.id WHERE d.source='seeded'",
    )
    if not rows:
        for org in ("one", "two"):
            await reconcile.reconcile_organization(app.scope, app.world.org[org], apply=True)
        for key, project, acl in (
            ("EV-A-END", "a", "knowledge:read"),
            ("EV-B-END", "b", "knowledge:read"),
            ("EV-DEFAULT-END", "default", "knowledge:read"),
            ("EV-NOSTAMP-END", "a", None),
        ):
            await _document(app, key, project, acl=acl)
        rows = await _fetch(
            app.database,
            "SELECT d.id, c.id AS chunk, d.external_id AS key, d.source_url AS url FROM documents d "
            "JOIN documentation_chunks c ON c.document_id=d.id WHERE d.source='seeded'",
        )
    return {row["key"]: dict(row) for row in rows}


async def _incident(app, project="a") -> uuid.UUID:
    return (await _fetch(
        app.database,
        "INSERT INTO incidents (organization_id, project_id, title, description, status, severity, "
        "reported_by) VALUES ($1,$2,$3,$3,'closed','high',$4) RETURNING id",
        app.world.org["one"], app.world.project[project], f"{QUERY} host", app.world.user["everyone"],
    ))[0]["id"]


def _item(marker: str, **fields) -> EvidenceItem:
    fields.setdefault("reference", f"ref:{marker}")
    return EvidenceItem(source="jira", summary=marker, retrieved_at=datetime.now(UTC), **fields)


def _doc_item(planted, key) -> EvidenceItem:
    row = planted[key]
    return _item(f"SNIPPET-{key}", reference=row["url"], document_id=row["id"])


async def _save(app, items, label: str) -> uuid.UUID:
    """An investigation on a new project-A incident, saved by `everyone`. Every
    piece of generated text carries `label`."""
    incident = await _incident(app)
    result = InvestigationResult(
        evidence=items,
        hypotheses=[RootCauseHypothesis(
            description=f"HYP-{label}", confidence=0.5,
            supporting_evidence_ids=[items[0].reference],
        )],
        suggested_owner_team=f"TEAM-{label}",
        suggested_next_steps=[f"STEP-{label}"],
        critique_issues=[f"ISSUE-{label}"],
    )
    await app.call(
        "everyone", incidents.record_investigation_result,
        app.world.org["one"], incident, result,
    )
    return incident


async def _timeline(http, who, incident) -> tuple[str, dict]:
    response = await http(who, "GET", f"/incidents/{incident}/timeline")
    assert response.status_code == 200, f"{who}: {response.text}"
    [entry] = [e for e in response.json() if e["event_type"] == "investigation"]
    return response.text, entry["event_data"]


def _assert_view(text, data, who, label, visible: set[str], total: set[str]) -> None:
    for marker in total:
        assert (marker in text) is (marker in visible), f"{who} {label} {marker}"
    complete = visible == total
    generated = [f"{kind}-{label}" for kind in ("HYP", "TEAM", "STEP", "ISSUE")]
    assert [g in text for g in generated] == [complete] * 4, f"{who} {label}"
    assert bool(data.get("restricted")) is not complete, f"{who} {label}"
    if not complete:
        assert data["live_evidence"] is None and data["hypotheses"] == []


# --------------------------------------------------------------------------
# stored investigations
# --------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ("off", "enforce"))
@pytest.mark.parametrize("who", READS_A)
async def test_mixed_project_evidence_is_filtered_for_each_reader(
    app, planted, http, monkeypatch, who, mode
) -> None:
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
    label = f"MIX-{who}-{mode}"
    incident = await _save(
        app, [_doc_item(planted, "EV-A-END"), _doc_item(planted, "EV-B-END")], label
    )
    text, data = await _timeline(http, who, incident)
    knowledge = SCOPES[who][0]
    total = {"SNIPPET-EV-A-END", "SNIPPET-EV-B-END"}
    visible = {f"SNIPPET-EV-{p.upper()}-END" for p in ("a", "b") if p in knowledge}
    _assert_view(text, data, who, label, visible, total)
    # a hidden item leaves nothing behind, not even its address
    for project in ("a", "b"):
        if project not in knowledge:
            assert planted[f"EV-{project.upper()}-END"]["url"] not in text


async def test_the_saved_item_records_its_source_and_the_stored_row_is_untouched(
    app, planted, http
) -> None:
    incident = await _save(app, [_doc_item(planted, "EV-B-END")], "STAMP")
    await _timeline(http, "incident_only", incident)
    [row] = await _fetch(
        app.database, f"SELECT event_data FROM incident_timeline WHERE incident_id='{incident}'"
    )
    stored = json.loads(row["event_data"])
    assert stored["evidence"][0]["project_id"] == str(app.world.project["b"])
    assert stored["evidence"][0]["permission_code"] == "knowledge:read"
    assert stored["hypotheses"][0]["description"] == "HYP-STAMP"


@pytest.mark.parametrize(
    ("case", "who_sees"),
    [
        # live lookups carry the connector's project
        ("live", {"everyone", "a_only", "restricted_b_partial", "multi"}),
        # saved before sources were recorded, resolved by address or chunk
        ("url", {"everyone", "a_only", "restricted_b_partial", "multi"}),
        ("chunk", {"everyone", "a_only", "restricted_b_partial", "multi"}),
        # nothing to resolve: only someone who can read every project
        ("unresolvable", {"everyone"}),
        # never reconciled, foreign, partial or unknown: nobody
        ("unstamped-document", set()),
        ("foreign-project", set()),
        ("half-stamped", set()),
        ("unknown-code", set()),
        ("missing-document", set()),
    ],
)
async def test_every_kind_of_saved_evidence_fails_closed(app, planted, http, case, who_sees) -> None:
    b, project_b = planted["EV-B-END"], app.world.project["b"]
    marker = f"SNIPPET-{case}"
    item = {
        "live": lambda: _item(marker, project_id=project_b, permission_code="knowledge:read"),
        "url": lambda: _item(marker, reference=b["url"]),
        "chunk": lambda: _item(marker, reference=f"chunk:{b['chunk']}"),
        "unresolvable": lambda: _item(marker, reference="https://elsewhere.test/42"),
        "unstamped-document": lambda: _item(marker, document_id=planted["EV-NOSTAMP-END"]["id"]),
        "foreign-project": lambda: _item(
            marker, project_id=app.world.project["c"], permission_code="knowledge:read"),
        "half-stamped": lambda: _item(marker, project_id=app.world.project["a"]),
        "unknown-code": lambda: _item(
            marker, project_id=app.world.project["a"], permission_code="tenancy:manage"),
        "missing-document": lambda: _item(marker, document_id=uuid.uuid4()),
    }[case]()
    incident = await _save(app, [item], case)
    for who in READS_A:
        text, data = await _timeline(http, who, incident)
        _assert_view(text, data, who, case, {marker} if who in who_sees else set(), {marker})


async def test_revoking_access_hides_evidence_saved_earlier(app, planted, http) -> None:
    incident = await _save(app, [_doc_item(planted, "EV-B-END")], "REVOKE")
    marker = {"SNIPPET-EV-B-END"}
    _assert_view(*await _timeline(http, "multi", incident), "multi", "REVOKE", marker, marker)
    await _revoke(app, "multi-b", "knowledge:read")
    try:
        _assert_view(*await _timeline(http, "multi", incident), "multi", "REVOKE", set(), marker)
    finally:
        await _grant(app, "multi-b", "knowledge:read")
    _assert_view(*await _timeline(http, "multi", incident), "multi", "REVOKE", marker, marker)


@pytest.mark.parametrize(
    ("change", "still_visible"),
    [
        ("new-version", True),  # re-synced: the item follows the current version
        ("moved", False),  # now belongs to project B
        ("deleted", False),
        ("quarantined", False),
    ],
)
async def test_a_later_change_to_the_source_applies_to_saved_evidence(
    app, planted, http, change, still_visible
) -> None:
    key = f"EV-LATER-{change}"
    row = await _document(app, key, "a")
    incident = await _save(app, [_item(f"SNIPPET-{key}", document_id=row["id"])], key)
    marker = {f"SNIPPET-{key}"}
    # restricted_b reads project A but is denied project B
    _assert_view(*await _timeline(http, "restricted_b", incident), "restricted_b", key, marker, marker)
    statement = {
        "moved": f"UPDATE documents SET project_id='{app.world.project['b']}' WHERE id='{row['id']}'",
        "deleted": f"UPDATE documents SET deleted_at=now() WHERE id='{row['id']}'",
        "quarantined": f"UPDATE documents SET acl_permission_code='system:quarantined' WHERE id='{row['id']}'",
        "new-version": f"UPDATE documents SET superseded_at=now() WHERE id='{row['id']}'",
    }[change]
    await _exec(app.database, statement)
    if change == "new-version":
        await _exec(
            app.database,
            "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
            "title, status, version, acl_permission_code) SELECT organization_id, project_id, source, "
            f"external_id, 'v2', title, status, 2, acl_permission_code FROM documents WHERE id='{row['id']}'",
        )
    _assert_view(
        *await _timeline(http, "restricted_b", incident), "restricted_b", key,
        marker if still_visible else set(), marker,
    )


# --------------------------------------------------------------------------
# agents: investigations, postmortems, prompts -- REST and MCP
# --------------------------------------------------------------------------


@pytest.fixture()
def mcp(app, monkeypatch):
    from app.database.session import set_tenant_context
    from app.mcp import servers
    from app.mcp.oauth.constants import MCP_SCOPE, mcp_resource_identifier
    from app.mcp.tools import generate_postmortem, investigate_incident

    resource = mcp_resource_identifier()
    monkeypatch.setattr(servers.server, "session_factory", app.scope)
    monkeypatch.setattr(servers.server, "set_tenant_context", set_tenant_context)

    def act_as(who):
        token = _token(app, who, scope=MCP_SCOPE, audience=resource, issuer=resource)
        for module in (generate_postmortem, investigate_incident):
            monkeypatch.setattr(module, "extract_bearer_token", lambda ctx: token)
        return investigate_incident.investigate_incident, generate_postmortem.generate_postmortem

    return act_as


@pytest.mark.parametrize("surface", ("rest", "mcp"))
async def test_a_deny_all_user_investigating_never_reaches_the_denied_project(
    app, planted, http, mcp, surface
) -> None:
    """Default mode: search enforcement is off, the explicit denial is not."""
    assert get_settings().retrieval_access_enforcement == "off"
    incident = await _incident(app)
    if surface == "rest":
        response = await http("restricted_b", "POST", f"/incidents/{incident}/investigate")
        assert response.status_code == 200, response.text
        output = response.text
    else:
        investigate, _ = mcp("restricted_b")
        output = json.dumps(await investigate(str(incident), None), default=str)
    prompts = app.llm.everything
    assert "EV-A-END" in prompts, "the check is vacuous if no evidence reached the model"
    for marker in ("EV-B-END", "EV-NOSTAMP-END", "CANARY-B"):
        assert marker not in prompts and marker not in output, marker
    # what was saved is attributed, so other readers are checked against it
    _, data = await _timeline(http, "restricted_b", incident)
    assert data["evidence"], "a reader entitled to it still sees the saved evidence"


async def test_a_permitted_user_investigating_still_reaches_every_project(app, planted, http) -> None:
    incident = await _incident(app)
    response = await http("everyone", "POST", f"/incidents/{incident}/investigate")
    assert response.status_code == 200, response.text
    assert "EV-B-END" in app.llm.everything


@pytest.mark.parametrize("surface", ("rest", "mcp"))
@pytest.mark.parametrize("mixed", (False, True))
async def test_a_postmortem_is_drafted_only_from_its_own_projects_evidence(
    app, planted, http, mcp, surface, mixed
) -> None:
    label = f"PM-{surface}-{mixed}"
    items = [_doc_item(planted, "EV-A-END")]
    if mixed:
        items.append(_doc_item(planted, "EV-B-END"))
    incident = await _save(app, items, label)
    app.llm.prompts.clear()
    # `everyone` may read project B, so only the project rule can exclude it
    if surface == "rest":
        response = await http("everyone", "POST", f"/incidents/{incident}/postmortem")
        assert response.status_code == 201, response.text
        output = response.text
    else:
        _, draft = mcp("everyone")
        output = json.dumps(await draft(str(incident), None), default=str)
    prompts = app.llm.everything
    assert prompts, "the model was not called"
    assert (f"HYP-{label}" in prompts) is not mixed, prompts[-600:]
    for text in (prompts, output):
        assert "EV-B-END" not in text and (not mixed or f"HYP-{label}" not in text)

    async with app.scope() as session:
        await tenancy.set_tenant_context(session, app.world.org["one"])
        report = await evidence_report.cross_project_postmortems(session, app.world.org["one"])
    listed = {entry["incident_id"] for entry in report}
    assert (str(incident) in listed) is mixed
    assert "SNIPPET" not in json.dumps(report) and "HYP-" not in json.dumps(report)


async def test_a_denied_triggerer_does_not_feed_a_draft(app, planted, http) -> None:
    await _revoke(app, "restricted_b_partial-b", "knowledge:read")  # unrelated project
    try:
        await _grant(app, "org-restricted_b_partial", "postmortem:write")
        await _revoke(app, "org-restricted_b_partial", "knowledge:read")
        incident = await _save(app, [_doc_item(planted, "EV-A-END")], "PM-NOKNOW")
        app.llm.prompts.clear()
        response = await http("restricted_b_partial", "POST", f"/incidents/{incident}/postmortem")
        assert response.status_code == 201, response.text
        assert app.llm.prompts and "HYP-PM-NOKNOW" not in app.llm.everything
    finally:
        await _revoke(app, "org-restricted_b_partial", "postmortem:write")
        await _grant(app, "org-restricted_b_partial", "knowledge:read")
        await _grant(app, "restricted_b_partial-b", "knowledge:read")


# --------------------------------------------------------------------------
# default-mode search: an explicit deny-all holds
# --------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ("off", "report"))
@pytest.mark.parametrize("path", ("/search/recent-changes", "/search/similar-incidents"))
async def test_default_mode_search_honours_only_the_explicit_denial(
    app, planted, http, monkeypatch, mode, path
) -> None:
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)
    body = {"query": QUERY, "top_k": 50}
    if path.endswith("similar-incidents"):
        body = {"description": QUERY, "top_k": 50}
    denied = (await http("restricted_b", "POST", path, json=body)).text
    for marker in ("EV-B-END", "EV-NOSTAMP-END", "CANARY-B"):
        assert marker not in denied, marker
    if path.endswith("recent-changes"):
        assert "EV-A-END" in denied
        # unchanged for people with no explicit denial, including one without knowledge:read
        for who in ("everyone", "knows_a", "incident_only"):
            others = (await http(who, "POST", path, json=body)).text
            assert "EV-B-END" in others and "EV-NOSTAMP-END" in others, who


@pytest.mark.parametrize("project,blocked", [("default", True), ("b", False)])
async def test_a_denied_filing_project_blocks_its_live_connector(app, project, blocked) -> None:
    secret = await encrypt_secret(get_kms(), "not-a-real-token")
    [row] = await _fetch(
        app.database,
        "INSERT INTO connector_configs (organization_id, project_id, source, credential_ref, config, "
        "status) VALUES ($1,NULL,'github',$2,'{}','active') RETURNING id",
        app.world.org["one"], secret,
    )
    role = (await _fetch(
        app.database,
        "INSERT INTO roles (organization_id, name) VALUES ($1,$2) RETURNING id",
        app.world.org["one"], f"deny-{project}",
    ))[0]["id"]
    # `a_only` reads project A's incidents; deny them everything on `project`
    await _exec(
        app.database,
        "INSERT INTO project_memberships (user_id, project_id, role_id) VALUES "
        f"('{app.world.user['a_only']}','{app.world.project[project]}','{role}')",
    )
    try:
        resolution = await app.call(
            "a_only",
            lambda s, actor: tenancy.resolve_live_evidence_connectors(
                s, actor, app.world.org["one"],
                incident_organization_id=app.world.org["one"],
                incident_project_id=app.world.project["a"], sources={"github"},
            ),
        )
        found = [c for c in resolution.credentials if c.connector_config_id == row["id"]]
        assert bool(found) is not blocked
        assert not [s for s in resolution.skipped if s.connector_config_id == row["id"]]
        if found:
            assert found[0].filed_under_project_id == app.world.project["default"]
    finally:
        await _exec(app.database, f"DELETE FROM project_memberships WHERE role_id='{role}'")
        await _exec(app.database, f"DELETE FROM roles WHERE id='{role}'")
        await _exec(app.database, f"DELETE FROM connector_configs WHERE id='{row['id']}'")


# --------------------------------------------------------------------------
# memory
# --------------------------------------------------------------------------


async def _remember(http, who, app, content, **fields):
    body = {"scope": "project", "memory_type": "fact", "content": content,
            "project_id": str(app.world.project["a"]), **fields}
    return await http(who, "POST", "/memories", json=body)


async def _seen_by(app, http, who, memory_id, marker) -> bool:
    """Whether every read path agrees the memory is visible."""
    listed = marker in (await http(who, "GET", "/memories?limit=100")).text
    opened = await http(who, "GET", f"/memories/{memory_id}")
    assert opened.status_code in (200, 404)
    recalled = await app.call(who, lambda s, a: memory_service.recall_relevant(s, a, marker))
    answers = {listed, opened.status_code == 200, any(marker in m.content for m in recalled)}
    assert len(answers) == 1, f"{who} {marker}: paths disagree {answers}"
    return listed


async def test_project_memory_needs_knowledge_read_not_just_membership(app, http, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "memory_recall_limit", 50)
    monkeypatch.setattr(get_settings(), "memory_context_char_budget", 100_000)
    created = await _remember(http, "multi", app, "MEM-PLAIN-END")
    assert created.status_code == 201, created.text
    memory_id = created.json()["id"]
    assert await _seen_by(app, http, "a_only", memory_id, "MEM-PLAIN-END")
    for who in ("everyone", "nobody", "outsider"):  # no membership of project A
        assert not await _seen_by(app, http, who, memory_id, "MEM-PLAIN-END")

    await _revoke(app, "multi-a", "knowledge:read")  # still a member, still incident:read
    try:
        assert not await _seen_by(app, http, "multi", memory_id, "MEM-PLAIN-END")
        refused = await _remember(http, "multi", app, "MEM-REFUSED-END")
        assert refused.status_code == 403, refused.text
        for method in ("PATCH", "DELETE"):
            response = await http("multi", method, f"/memories/{memory_id}", json={"content": "x"})
            assert response.status_code == 404, response.text
    finally:
        await _grant(app, "multi-a", "knowledge:read")
    assert await _seen_by(app, http, "multi", memory_id, "MEM-PLAIN-END")


@pytest.mark.parametrize("scope", ("project", "user"))
async def test_a_memory_from_an_incident_follows_access_to_that_incident(
    app, http, monkeypatch, scope
) -> None:
    monkeypatch.setattr(get_settings(), "memory_recall_limit", 50)
    monkeypatch.setattr(get_settings(), "memory_context_char_budget", 100_000)
    marker = f"MEM-FROMB-{scope}-END"
    source = {"source_type": "incident", "source_id": str(app.world.incident["b"])}
    if scope == "user":
        source |= {"scope": "user", "project_id": None}
    refused = await _remember(http, "a_only", app, marker, **source)
    assert refused.status_code == 404 and marker not in refused.text, refused.text

    created = await _remember(http, "multi", app, marker, **source)
    assert created.status_code == 201, created.text
    memory_id = created.json()["id"]
    if scope == "project":  # a fellow member who cannot read the incident
        assert not await _seen_by(app, http, "a_only", memory_id, marker)
    assert await _seen_by(app, http, "multi", memory_id, marker)
    await _revoke(app, "multi-b", "incident:read")
    try:
        assert not await _seen_by(app, http, "multi", memory_id, marker)
    finally:
        await _grant(app, "multi-b", "incident:read")


# --------------------------------------------------------------------------
# curator views, findings, audit, history
# --------------------------------------------------------------------------


@pytest.fixture()
async def questions(app):
    """Recurring badly-rated questions, and a gap report built from them."""
    if not await _fetch(app.database, "SELECT 1 FROM knowledge_gap_reports"):
        for _ in range(2):
            [execution] = await _fetch(
                app.database,
                "INSERT INTO agent_executions (organization_id, user_id, agent_name, trigger_source, "
                "input_summary, status, confidence_score, error_detail) VALUES ($1,$2,'answer_question',"
                "'core_api',$3::jsonb,'succeeded',0.1,'ERRDETAIL-SECRET') RETURNING id",
                app.world.org["one"], app.world.user["restricted_b"],
                json.dumps({"query": "QUESTION-SECRET-END"}),
            )
            await _exec(
                app.database,
                "INSERT INTO answer_feedback (organization_id, execution_id, user_id, rating) VALUES "
                f"('{app.world.org['one']}','{execution['id']}','{app.world.user['restricted_b']}','not_helpful')",
            )
        await _exec(
            app.database,
            "INSERT INTO knowledge_gap_reports (organization_id, suggested_topic, topic_embedding, "
            "supporting_execution_ids, suggested_action, status) VALUES "
            f"('{app.world.org['one']}','TOPIC-SECRET-END','[0.1]'::jsonb,'[]'::jsonb,'new_runbook','open')",
        )
        for role in ("org-everyone", "org-restricted_b_partial", "restricted_b_partial-b",
                     "org-incident_only"):
            await _grant(app, role, "knowledge:review")
    return None


@pytest.mark.parametrize(
    "who",
    [
        "everyone",
        "restricted_b_partial",  # reviews everywhere, may not read B's incidents
        "incident_only",  # reviews everywhere, no knowledge:read
        "multi",
        "nobody",
        "outsider",
    ],
)
async def test_views_built_from_other_peoples_questions_need_full_read_access(
    app, questions, http, who
) -> None:
    for path in ("/knowledge/gaps", "/feedback/insights"):
        response = await http(who, "GET", path)
        if who == "everyone":
            assert response.status_code == 200 and "SECRET-END" in response.text, response.text
        else:
            assert "SECRET-END" not in response.text, f"{who} {path}"
            assert response.status_code == 403, f"{who} {path}: {response.text}"


async def test_ask_history_withholds_raw_error_text(app, questions, http) -> None:
    response = await http("restricted_b", "GET", "/ask/history")
    assert response.status_code == 200 and "QUESTION-SECRET-END" in response.text
    assert "ERRDETAIL-SECRET" not in response.text
    other = await http("everyone", "GET", "/ask/history")
    assert "QUESTION-SECRET-END" not in other.text


async def test_findings_pages_stay_full_when_some_findings_are_hidden(app, http) -> None:
    world = app.world
    # newest first: three findings restricted_b may not see, then three they may
    for number, project in enumerate(["a"] * 3 + ["b"] * 3):
        [finding] = await _fetch(
            app.database,
            "INSERT INTO proactive_findings (organization_id, project_id, finding_type, status, title, "
            "summary, fingerprint, support_count, detector_name, first_seen_at, last_seen_at) VALUES "
            "($1,$2,'recurring_incident_severity','active',$3,$3,$3,3,'t',now(),$4) RETURNING id",
            world.org["one"], world.project[project], f"FINDING-{project}-{number}",
            datetime(2026, 1, 1 + number, tzinfo=UTC),
        )
        for _ in range(3):
            await _exec(
                app.database,
                "INSERT INTO proactive_finding_evidence (finding_id, entity_type, entity_id, role) "
                f"VALUES ('{finding['id']}','incident','{await _incident(app, project)}','supporting_incident')",
            )
    seen = []
    for offset in (0, 2):
        page = (await http("restricted_b", "GET", f"/insights?limit=2&offset={offset}")).json()
        seen.append([row["id"] for row in page])
        assert "FINDING-b" not in json.dumps(page)
    assert [len(p) for p in seen] == [2, 1] and len(set(sum(seen, []))) == 3, seen


async def test_audit_reads_withhold_old_titles_and_descriptions(app, http) -> None:
    await _grant(app, "org-everyone", "audit:read")
    for action, kind, metadata in (
        ("document.propose", "document", {"title": "AUDIT-TITLE-SECRET"}),
        ("incident.update", "incident", {"changes": {"description": "AUDIT-NESTED-SECRET"}}),
        ("role.update", "role", {"description": "ROLE-DESCRIPTION-KEPT"}),
    ):
        await _exec(
            app.database,
            "INSERT INTO audit_logs (organization_id, actor, action, resource_type, metadata) VALUES "
            f"('{app.world.org['one']}','user:x','{action}','{kind}','{json.dumps(metadata)}'::jsonb)",
        )
    path = f"/organizations/{app.world.org['one']}/audit?limit=200"
    response = await http("everyone", "GET", path)
    assert response.status_code == 200, response.text
    assert "SECRET" not in response.text and "[withheld]" in response.text
    assert "ROLE-DESCRIPTION-KEPT" in response.text
    assert (await http("multi", "GET", path)).status_code == 403
    stored = await _fetch(app.database, "SELECT metadata::text FROM audit_logs")
    assert any("AUDIT-TITLE-SECRET" in r["metadata"] for r in stored if r["metadata"])


# --------------------------------------------------------------------------
# negative control
# --------------------------------------------------------------------------


async def test_negative_control_a_missing_evidence_check_is_detected(
    app, planted, http, monkeypatch
) -> None:
    from app.core.incidents import evidence_sources

    async def allow_everything(session, actor, items, **kwargs):
        return lambda item: True

    incident = await _save(app, [_doc_item(planted, "EV-B-END")], "CONTROL")
    monkeypatch.setattr(evidence_sources, "readable_items", allow_everything)
    text, _ = await _timeline(http, "incident_only", incident)
    assert "SNIPPET-EV-B-END" in text, "this suite would not notice a leak"
