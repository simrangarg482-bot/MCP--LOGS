"""P7 on real PostgreSQL: opening, browsing and reviewing documents, graph
nodes, proactive findings, knowledge gaps and feedback insights, as `ekip_app`,
through the REST application and the MCP handlers.

Every document carries a unique marker in its title and content, so one search
of a whole response shows exactly which documents it spoke about. The people and
their projects are those of `world.py`; this module additionally makes three of
them reviewers in different, partial ways (see `REVIEW`).
"""

from __future__ import annotations

import json
import re
import uuid

import pytest
from sqlalchemy import true

from app.core.knowledge import access as document_access
from app.ingestion import reconcile
from app.shared.config.settings import get_settings
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.test_access_postgres import _token, http  # noqa: F401  (fixture)
from tests.security.test_enforcement_postgres import SCOPES

MODES = ("off", "enforce")
PEOPLE = list(SCOPES)

#: marker -> project, for ordinary published documents
GENERAL = {f"PUB-{p.upper()}-END": p for p in ("default", "a", "b", "c")}
#: marker -> incident, for documents about an incident (titles come from `world.py`)
INCIDENT = {
    f"doc {kind}-{key}": key for key in ("a", "b") for kind in ("incident", "runbook", "linked")
} | {"doc incident-c": "c"}
#: never readable by anyone, in any mode
NEVER = ("HIDDEN-NOSTAMP-END", "HIDDEN-QUAR-END", "HIDDEN-OLD-END", "HIDDEN-GONE-END", "doc orphan", "PROPORPHAN")
PROPOSALS = ("PROP-DEFAULT-END", "PROP-A-END", "PROP-B-END", "PROPLINK-B-END")

#: who -> the proposals they may review. Everyone else holds knowledge:review nowhere.
REVIEW = {
    # organization-wide reviewer who reads every incident
    "everyone": set(PROPOSALS),
    # organization-wide reviewer with a deny-all override on project B
    "restricted_b": {"PROP-DEFAULT-END", "PROP-A-END"},
    # reviewer on project A only
    "multi": {"PROP-A-END"},
    # reviewer on project B who may NOT read project B's incidents
    "restricted_b_partial": {"PROP-B-END"},
}

_MARKER = re.compile(
    r"(?:PUB|PROP|PROPLINK|PROPORPHAN|HIDDEN)-[A-Z-]*?END|doc (?:incident|runbook|linked|orphan)(?:-[abc])?"
)


def found(payload) -> set[str]:
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    return set(_MARKER.findall(text))


def readable(who: str, mode: str) -> set[str]:
    """The same in every mode: `retrieval_access_enforcement` governs search only."""
    knowledge, incident = SCOPES[who]
    general = {m for m, p in GENERAL.items() if p in knowledge}
    return general | {title for title, key in INCIDENT.items() if key in incident}


def _error(response) -> dict:
    body = response.json()
    return {k: v for k, v in body.items() if k not in ("detail", "request_id", "correlation_id")}


@pytest.fixture()
async def docs(app, monkeypatch):
    """Plant the extra documents once per module; return `{marker: id}`."""
    world = app.world

    async def plant(marker, *, project, org="one", status="published", source="seeded",
                    acl="knowledge:read", extra="", metadata=None):
        document_id = (await _fetch(
            app.database,
            "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, "
            "title, status, version, acl_permission_code) VALUES ($1,$2,$3,$4,$4,$4,$5,1,$6) RETURNING id",
            world.org[org], world.project[project], source, marker, status, acl,
        ))[0]["id"]
        if extra:
            await _exec(app.database, f"UPDATE documents SET {extra} WHERE id='{document_id}'")
        for key, value in {"content": f"{marker} body", **(metadata or {})}.items():
            await _exec(
                app.database,
                "INSERT INTO document_metadata (document_id, key, value) VALUES ($1,$2,$3)",
                document_id, key, value,
            )

    if not await _fetch(app.database, "SELECT 1 FROM documents WHERE title='PUB-A-END'"):
        for org in ("one", "two"):
            await reconcile.reconcile_organization(app.scope, world.org[org], apply=True)
        for marker, project in GENERAL.items():
            await plant(marker, project=project, org="two" if project == "c" else "one")
        await plant("HIDDEN-NOSTAMP-END", project="a", acl=None)  # never reconciled
        await plant("HIDDEN-QUAR-END", project="a", acl="system:quarantined")
        await plant("HIDDEN-OLD-END", project="a", extra="superseded_at=now()")
        await plant("HIDDEN-GONE-END", project="a", extra="deleted_at=now()")
        proposal = {"status": "proposed", "source": "manual", "acl": None}
        for project in ("default", "a", "b"):
            await plant(f"PROP-{project.upper()}-END", project=project, **proposal)
        await plant("PROPLINK-B-END", project="b", **proposal,
                    metadata={"source_incident_id": str(world.incident["b"])})
        for number in ("ONE", "TWO"):
            await plant(f"PROPORPHAN-{number}-END", project="a", **proposal,
                        metadata={"source_incident_id": str(uuid.uuid4())})
        for role in ("org-restricted_b", "multi-a", "restricted_b_partial-b"):
            await _exec(
                app.database,
                "INSERT INTO permissions (code) VALUES ('knowledge:review') ON CONFLICT (code) DO NOTHING",
            )
            await _exec(
                app.database,
                "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
                f"WHERE r.name='{role}' AND p.code='knowledge:review' ON CONFLICT DO NOTHING",
            )
    rows = await _fetch(app.database, "SELECT id, title FROM documents")
    return {row["title"]: row["id"] for row in rows}


def _mode(monkeypatch, mode: str) -> None:
    monkeypatch.setattr(get_settings(), "retrieval_access_enforcement", mode)


# --------------------------------------------------------------------------
# browsing and opening
# --------------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", PEOPLE)
async def test_browse_lists_exactly_what_may_be_read(docs, http, monkeypatch, who, mode) -> None:
    _mode(monkeypatch, mode)
    response = await http(who, "GET", "/knowledge?limit=100")
    assert response.status_code == 200, response.text
    assert found(response.json()) == readable(who, mode)
    assert len(response.json()) == len(readable(who, mode))


@pytest.mark.parametrize("who", ["a_only", "knows_a", "restricted_b"])
async def test_browse_pages_stay_full_so_their_size_reveals_nothing(docs, http, monkeypatch, who) -> None:
    _mode(monkeypatch, "enforce")
    sizes, seen = [], set()
    for offset in range(0, 40, 2):
        page = (await http(who, "GET", f"/knowledge?limit=2&offset={offset}")).json()
        if not page:
            break
        sizes.append(len(page))
        seen |= found(page)
    assert seen == readable(who, "enforce")
    assert all(size == 2 for size in sizes[:-1]) and sum(sizes) == len(seen), sizes


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", PEOPLE)
async def test_opening_a_document_agrees_with_the_listing(docs, http, monkeypatch, who, mode) -> None:
    _mode(monkeypatch, mode)
    unknown = await http(who, "GET", f"/knowledge/{uuid.uuid4()}")
    assert unknown.status_code == 404
    allowed = readable(who, mode) | REVIEW.get(who, set())
    for title, document_id in docs.items():
        if not found(title):
            continue
        response = await http(who, "GET", f"/knowledge/{document_id}")
        if title in allowed:
            assert response.status_code == 200, f"{who} {mode} {title}: {response.text}"
        else:
            # indistinguishable from a document that does not exist
            assert response.status_code == 404, f"{who} {mode} {title}: {response.text}"
            assert _error(response) == _error(unknown)
            assert not found(response.text), f"{who} {mode} {title}"


async def test_documents_never_readable_by_anyone(docs, http) -> None:
    for who in PEOPLE:
        listed = found((await http(who, "GET", "/knowledge?limit=100")).json())
        assert not [m for m in listed if m.startswith(NEVER)], who


# --------------------------------------------------------------------------
# review queue and review actions
# --------------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", PEOPLE)
async def test_review_queue_lists_exactly_the_reviewable_proposals(docs, http, monkeypatch, who, mode) -> None:
    _mode(monkeypatch, mode)
    response = await http(who, "GET", "/knowledge/proposed?limit=100")
    if who not in REVIEW:
        assert response.status_code == 403, response.text
        assert not found(response.text)
        return
    assert response.status_code == 200, response.text
    assert found(response.json()) == REVIEW[who]
    assert len(response.json()) == len(REVIEW[who])


@pytest.mark.parametrize(
    ("who", "marker"),
    [
        ("restricted_b", "PROP-B-END"),  # deny-all on the project
        ("restricted_b", "PROPLINK-B-END"),
        ("multi", "PROP-B-END"),  # reviewer elsewhere
        ("restricted_b_partial", "PROPLINK-B-END"),  # may review B, not read its incident
        ("restricted_b_partial", "PROP-A-END"),
        ("nobody", "PROP-A-END"),
        ("outsider", "PROP-A-END"),  # another organization
    ],
)
async def test_review_actions_on_an_unreadable_proposal_answer_not_found(docs, app, http, who, marker) -> None:
    before = await _fetch(app.database, f"SELECT * FROM documents WHERE id='{docs[marker]}'")
    unknown = await http(who, "POST", f"/knowledge/{uuid.uuid4()}/publish")
    for method, suffix, body in (
        ("PATCH", "", {"title": "changed", "content": "changed"}),
        ("POST", "/publish", None),
        ("POST", "/reject", None),
    ):
        response = await http(who, method, f"/knowledge/{docs[marker]}{suffix}", json=body)
        assert response.status_code == 404, f"{method}{suffix}: {response.status_code} {response.text}"
        assert not found(response.text)
    assert unknown.status_code == 404
    assert await _fetch(app.database, f"SELECT * FROM documents WHERE id='{docs[marker]}'") == before


async def test_someone_who_can_read_but_not_review_is_told_forbidden(docs, http) -> None:
    response = await http("a_only", "POST", f"/knowledge/{docs['PUB-A-END']}/reject")
    assert response.status_code == 403, response.text


async def test_a_proposal_about_a_missing_incident_exposes_nothing(docs, app, http) -> None:
    first, second = docs["PROPORPHAN-ONE-END"], docs["PROPORPHAN-TWO-END"]
    for method, suffix, body, status in (
        ("GET", "", None, 404),
        ("PATCH", "", {"title": "t"}, 404),
        ("POST", "/publish", None, 409),
    ):
        response = await http("everyone", method, f"/knowledge/{first}{suffix}", json=body)
        assert response.status_code == status, response.text
        assert not found(response.text), response.text
    # it can still be removed, without being echoed back
    response = await http("everyone", "POST", f"/knowledge/{second}/reject")
    assert response.status_code == 200, response.text
    assert not found(response.text) and response.json()["content"] is None
    row = await _fetch(app.database, f"SELECT deleted_at FROM documents WHERE id='{second}'")
    assert row[0]["deleted_at"] is not None


async def test_the_audit_log_keeps_no_title(docs, app, http) -> None:
    response = await http(
        "everyone", "POST", "/knowledge",
        json={"title": "AUDIT-TITLE-CANARY", "content": "c", "project_id": str(app.world.project["b"])},
    )
    assert response.status_code == 201, response.text
    rows = await _fetch(app.database, "SELECT * FROM audit_logs WHERE action='document.propose'")
    assert rows and "AUDIT-TITLE-CANARY" not in str([dict(r) for r in rows])
    await _exec(app.database, f"UPDATE documents SET deleted_at=now() WHERE id='{response.json()['id']}'")


# --------------------------------------------------------------------------
# MCP
# --------------------------------------------------------------------------


@pytest.fixture()
def mcp(app, monkeypatch):
    from app.database.session import set_tenant_context
    from app.mcp import servers
    from app.mcp.oauth.constants import MCP_SCOPE, mcp_resource_identifier
    from app.mcp.resources import document_resource
    from app.mcp.tools import propose_runbook_update

    resource = mcp_resource_identifier()
    monkeypatch.setattr(servers.server, "session_factory", app.scope)
    monkeypatch.setattr(servers.server, "set_tenant_context", set_tenant_context)

    def act_as(who):
        token = _token(app, who, scope=MCP_SCOPE, audience=resource, issuer=resource)
        for module in (document_resource, propose_runbook_update):
            monkeypatch.setattr(module, "extract_bearer_token", lambda ctx: token)
        return document_resource.get_document_resource, propose_runbook_update.propose_runbook_update

    return act_as


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", ["everyone", "restricted_b", "knows_a", "nobody", "outsider"])
async def test_mcp_document_resource_follows_the_same_rules(docs, mcp, monkeypatch, who, mode) -> None:
    from app.core.exceptions import NotFoundError

    _mode(monkeypatch, mode)
    read, _propose = mcp(who)
    allowed = readable(who, mode) | REVIEW.get(who, set())
    for title, document_id in docs.items():
        if not found(title):
            continue
        if title in allowed:
            assert title in found(await read(str(document_id), None)), title
        else:
            with pytest.raises(NotFoundError) as caught:
                await read(str(document_id), None)
            assert not found(f"{caught.value} {caught.value.detail}"), title


async def test_mcp_cannot_propose_about_an_unreadable_incident(docs, app, mcp) -> None:
    _read, propose = mcp("restricted_b")
    before = (await _fetch(app.database, "SELECT count(*) AS n FROM documents"))[0]["n"]
    with pytest.raises(Exception) as caught:
        await propose("t", "c", None, source_incident_id=str(app.world.incident["b"]))
    assert "CANARY-B" not in str(caught.value)
    assert (await _fetch(app.database, "SELECT count(*) AS n FROM documents"))[0]["n"] == before


# --------------------------------------------------------------------------
# knowledge graph and proactive findings
# --------------------------------------------------------------------------


@pytest.fixture()
async def linked_graph(docs, app):
    """Documents of several kinds connected to project A's incident, and one
    finding built from them."""
    world = app.world
    targets = ("PUB-A-END", "PUB-DEFAULT-END", "doc linked-a", "PUB-B-END", "HIDDEN-QUAR-END")
    if not await _fetch(app.database, "SELECT 1 FROM knowledge_graph_edges LIMIT 1"):
        for title in targets:
            await _exec(
                app.database,
                "INSERT INTO knowledge_graph_edges (organization_id, project_id, source_entity_type, "
                "source_entity_id, relationship_type, target_entity_type, target_entity_id, "
                "provenance_type, status, created_by) VALUES "
                "($1,$2,'document',$3,'documents','incident',$4,'deterministic_extraction','active','test')",
                world.org["one"], world.project["a"], docs[title], world.incident["a"],
            )
        for key, project, anchor in (("finding-a", "a", "a"), ("finding-b", "b", "b")):
            finding = (await _fetch(
                app.database,
                "INSERT INTO proactive_findings (organization_id, project_id, finding_type, status, title, "
                "summary, fingerprint, support_count, detector_name, first_seen_at, last_seen_at) VALUES "
                "($1,$2,'incident_multi_document','active',$3,$3,$4,$5,'test',now(),now()) RETURNING id",
                world.org["one"], world.project[project], f"STORED-{project.upper()} PUB-B-END",
                key, len(targets) - 1,
            ))[0]["id"]
            evidence = [("incident", world.incident[anchor], "anchor_incident")] + [
                ("document", docs[title], "supporting_document") for title in targets[:-1]
            ]
            for entity_type, entity_id, role in evidence:
                await _exec(
                    app.database,
                    "INSERT INTO proactive_finding_evidence (finding_id, entity_type, entity_id, role) "
                    "VALUES ($1,$2,$3,$4)",
                    finding, entity_type, entity_id, role,
                )
    rows = await _fetch(app.database, "SELECT id, fingerprint FROM proactive_findings")
    return {row["fingerprint"]: row["id"] for row in rows}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", PEOPLE)
async def test_graph_neighbours_are_only_readable_documents(
    docs, linked_graph, app, http, monkeypatch, who, mode
) -> None:
    _mode(monkeypatch, mode)
    incident = app.world.incident["a"]
    linked = {"PUB-A-END", "PUB-DEFAULT-END", "doc linked-a", "PUB-B-END"}
    for path in ("relationships", "related?depth=2"):
        response = await http(who, "GET", f"/knowledge-graph/entities/incident/{incident}/{path}")
        if "a" in SCOPES[who][1]:
            assert response.status_code == 200, response.text
            allowed = readable(who, mode)
            assert found(response.text) >= linked & allowed, f"{who} {mode} {path}"
            # nothing unreadable, including neighbours of neighbours
            assert found(response.text) <= allowed, f"{who} {mode} {path}"
        else:
            assert response.status_code in (403, 404), response.text
            assert not found(response.text)


@pytest.mark.parametrize("who", ["restricted_b", "restricted_b_partial", "a_only", "nobody", "outsider"])
async def test_graph_nodes_cannot_be_opened_directly(docs, app, http, monkeypatch, who) -> None:
    _mode(monkeypatch, "enforce")
    for kind, entity_id in (
        ("document", docs["doc linked-b"]),
        ("document", docs["HIDDEN-QUAR-END"]),
        ("postmortem", app.world.postmortem["b"]),  # approved: still needs incident:read
        ("incident", app.world.incident["b"]),
    ):
        for path in ("relationships", "related"):
            response = await http(who, "GET", f"/knowledge-graph/entities/{kind}/{entity_id}/{path}")
            assert response.status_code in (403, 404), f"{who} {kind} {path}: {response.text}"
            assert not found(response.text) and "CANARY" not in response.text


async def test_graph_still_opens_for_a_permitted_reader(docs, app, http, monkeypatch) -> None:
    _mode(monkeypatch, "enforce")
    for kind, entity_id in (("document", docs["doc linked-b"]), ("postmortem", app.world.postmortem["b"])):
        response = await http("everyone", "GET", f"/knowledge-graph/entities/{kind}/{entity_id}/relationships")
        assert response.status_code == 200 and response.json(), response.text


@pytest.mark.parametrize("who", ["everyone", "restricted_b", "a_only", "nobody", "outsider"])
async def test_findings_state_only_what_their_reader_may_see(
    docs, linked_graph, http, monkeypatch, who
) -> None:
    _mode(monkeypatch, "enforce")
    listed = await http(who, "GET", "/insights?limit=100")
    assert listed.status_code == 200, listed.text
    visible = {row["id"] for row in listed.json()}
    incidents = SCOPES[who][1]
    expected = {str(linked_graph[f"finding-{p}"]) for p in ("a", "b") if p in incidents}
    assert visible == expected

    for key, finding_id in linked_graph.items():
        response = await http(who, "GET", f"/insights/{finding_id}")
        if str(finding_id) not in expected:
            assert response.status_code == 404 and not found(response.text), response.text
            continue
        body = response.json()
        assert found(body) <= readable(who, "enforce"), f"{who} {key}"
        if "b" in SCOPES[who][0]:  # sees all four documents: the stored text stands
            assert body["support_count"] == 4 and body["title"].startswith("STORED-")
        else:
            assert body["support_count"] == 3, body
            assert body["title"].startswith("3 documents") and "STORED" not in json.dumps(body)
    if who == "restricted_b":
        assert "PUB-B-END" not in listed.text and "STORED" not in listed.text


# --------------------------------------------------------------------------
# curator-wide views
# --------------------------------------------------------------------------


@pytest.fixture()
async def gap_report(docs, app):
    existing = await _fetch(app.database, "SELECT id FROM knowledge_gap_reports")
    if existing:
        return existing[0]["id"]
    return (await _fetch(
        app.database,
        "INSERT INTO knowledge_gap_reports (organization_id, suggested_topic, topic_embedding, "
        "supporting_execution_ids, suggested_action, related_document_id, status) VALUES "
        "($1,'GAP-TOPIC','[0.1]'::jsonb,'[]'::jsonb,'update_existing',$2,'open') RETURNING id",
        app.world.org["one"], docs["HIDDEN-QUAR-END"],
    ))[0]["id"]


@pytest.mark.parametrize("who", [p for p in PEOPLE if p not in ("everyone", "outsider")])
async def test_organization_wide_views_need_review_on_every_project(
    gap_report, app, http, who
) -> None:
    for method, path in (
        ("GET", "/knowledge/gaps"),
        ("POST", f"/knowledge/gaps/{gap_report}/dismiss"),
        ("GET", "/feedback/insights"),
    ):
        response = await http(who, method, path)
        assert response.status_code == 403, f"{who} {path}: {response.status_code} {response.text}"
        assert "GAP-TOPIC" not in response.text and not found(response.text)
    row = await _fetch(app.database, "SELECT status FROM knowledge_gap_reports")
    assert row[0]["status"] == "open"


async def test_a_curator_sees_the_views_but_no_unreadable_related_document(
    gap_report, docs, app, http
) -> None:
    assert (await http("everyone", "GET", "/feedback/insights")).status_code == 200
    response = await http("everyone", "GET", "/knowledge/gaps")
    assert response.status_code == 200, response.text
    [report] = response.json()
    assert report["related_document_id"] is None and report["suggested_action"] == "new_runbook"

    await _exec(app.database, f"UPDATE knowledge_gap_reports SET related_document_id='{docs['PUB-B-END']}'")
    [report] = (await http("everyone", "GET", "/knowledge/gaps")).json()
    assert report["related_document_id"] == str(docs["PUB-B-END"])
    assert report["suggested_action"] == "update_existing"
    # another organization's curator-less user sees nothing of it
    assert "GAP-TOPIC" not in (await http("outsider", "GET", "/knowledge/gaps")).text


# --------------------------------------------------------------------------
# revocation
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("who", "role", "code", "title", "mode"),
    [
        ("knows_a", "knows_a-a", "knowledge:read", "PUB-A-END", "enforce"),
        ("multi", "multi-b", "incident:read", "doc linked-b", "off"),
        ("multi", "multi-a", "knowledge:review", "PROP-A-END", "off"),
    ],
)
async def test_revocation_applies_to_the_next_request(
    docs, app, http, monkeypatch, who, role, code, title, mode
) -> None:
    _mode(monkeypatch, mode)
    path = f"/knowledge/{docs[title]}"
    assert (await http(who, "GET", path)).status_code == 200
    await _exec(
        app.database,
        "DELETE FROM role_permissions rp USING roles r, permissions p WHERE rp.role_id=r.id "
        f"AND rp.permission_id=p.id AND r.name='{role}' AND p.code='{code}'",
    )
    try:
        response = await http(who, "GET", path)
        assert response.status_code == 404 and not found(response.text), response.text
        for listing in ("/knowledge?limit=100", "/knowledge/proposed?limit=100"):
            assert title not in (await http(who, "GET", listing)).text, listing
    finally:
        await _exec(
            app.database,
            "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
            f"WHERE r.name='{role}' AND p.code='{code}'",
        )
    assert (await http(who, "GET", path)).status_code == 200


# --------------------------------------------------------------------------
# negative controls: the suite notices a missing check
# --------------------------------------------------------------------------


async def test_negative_control_a_missing_open_check_is_detected(docs, http, monkeypatch) -> None:
    _mode(monkeypatch, "enforce")

    async def allow(session, actor, row):
        return row is not None

    monkeypatch.setattr(document_access, "can_read_document", allow)
    response = await http("nobody", "GET", f"/knowledge/{docs['doc linked-b']}")
    assert response.status_code == 200 and found(response.text), "this suite would not notice a leak"


async def test_negative_control_a_missing_list_clause_is_detected(docs, http, monkeypatch) -> None:
    _mode(monkeypatch, "enforce")
    monkeypatch.setattr(document_access, "published_documents_clause", lambda actor: true())
    listed = found((await http("knows_a", "GET", "/knowledge?limit=100")).json())
    assert listed - readable("knows_a", "enforce"), "this suite would not notice a leak"
