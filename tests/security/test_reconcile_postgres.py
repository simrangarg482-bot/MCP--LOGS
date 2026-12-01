"""P5 on real PostgreSQL: reconciliation of documents an older version indexed --
every category, dry run, application as `ekip_app`, repetition, interruption,
quarantine and recovery, and tenant isolation.

The world already holds mis-attributed incident documents, postmortem documents
and linked documents, an orphan, and connector content with no connector.
"""

from __future__ import annotations

import uuid

import pytest

from app.agents import service as agents_service
from app.ingestion import reconcile
from app.ingestion import service as ingestion
from app.ingestion.connectors import runbooks as runbooks_connector
from app.retrieval import embedding
from app.shared.security import encrypt_secret, get_kms
from scripts.reconcile_document_access import parse_args, refusal
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.world import EMBEDDING, QUERY

_VECTOR = "[" + ",".join(f"{value:.8f}" for value in EMBEDDING) + "]"


@pytest.fixture()
def legacy(database):
    """A fresh copy of the world per test, with extra legacy cases planted."""
    return database


@pytest.fixture(scope="function")
async def world(app):
    """Plant the connector scenarios once; later calls see them already present."""
    existing = await _fetch(app.database, "SELECT 1 FROM connector_configs LIMIT 1")
    if existing:
        return app.world

    async def connector(source, project, status="active"):
        async with app.scope():
            secret = await encrypt_secret(get_kms(), "not-a-real-token")
        rows = await _fetch(
            app.database,
            "INSERT INTO connector_configs (organization_id, project_id, source, credential_ref, config, status) "
            "VALUES ($1,$2,$3,$4,'{}',$5) RETURNING id",
            app.world.org["one"], app.world.project[project] if project else None, source, secret, status,
        )
        app.world.document[f"connector:{source}:{project}"] = rows[0]["id"]

    async def document(key, source, project="default", content=None, status="published", metadata=None):
        rows = await _fetch(
            app.database,
            "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, title, "
            "status, version) VALUES ($1,$2,$3,$4,$5,$4,$6,1) RETURNING id",
            app.world.org["one"], app.world.project[project], source, key, f"hash-{key}", status,
        )
        app.world.document[key] = rows[0]["id"]
        for name, value in (metadata or {}).items():
            await _exec(
                app.database, "INSERT INTO document_metadata (document_id, key, value) VALUES ($1,$2,$3)",
                rows[0]["id"], name, value,
            )
        if status == "published":
            await _exec(
                app.database,
                "INSERT INTO documentation_chunks (organization_id, project_id, document_id, chunk_index, "
                "content, embedding, source_offset_start, source_offset_end) VALUES ($1,$2,$3,0,$4,$5::vector,0,5)",
                app.world.org["one"], app.world.project[project], rows[0]["id"],
                content or f"{QUERY} {key}", _VECTOR,
            )

    await connector("github", "a")            # one connector: attributable
    await connector("slack", "a")             # two projects: ambiguous
    await connector("slack", "b")
    await connector("notion", None)           # organization-wide: default project
    await connector("notion", "default")      # same project: attributable
    await connector("confluence", "a", "disconnected")
    await connector("runbooks", None)
    await document("gh", "github")
    await document("chat", "slack")
    await document("wiki", "notion", project="b")
    await document("old-space", "confluence")
    await document("plain", "manual", project="b")
    await document("draft", "manual", project="b", status="proposed")
    await document(
        "wrong-ref", "incidents", metadata={"incident_id": str(app.world.incident["a"])}
    )
    await _exec(
        app.database, "UPDATE documents SET external_id=$2 WHERE id=$1",
        app.world.document["wrong-ref"], str(app.world.incident["current"]),
    )
    await _exec(
        app.database,
        "UPDATE documentation_chunks SET content = content || E'\\nAction items:\\n- [open] x' WHERE document_id=$1",
        app.world.document["runbook-b"],
    )
    return app.world


async def _state(app, key) -> tuple:
    row = (await _fetch(
        app.database,
        "SELECT p.name, d.acl_permission_code FROM documents d JOIN projects p ON p.id=d.project_id WHERE d.id=$1",
        app.world.document[key],
    ))[0]
    return row["name"], row["acl_permission_code"]


async def _fingerprint(app, organization_id) -> list:
    return [
        (await _fetch(
            app.database,
            f"SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM {table} t "
            "WHERE organization_id=$1",
            organization_id,
        ))[0][0]
        for table in ("documents", "documentation_chunks", "incidents_chunks")
    ]


EXPECTED = {
    "incident-a": ("a", "incident:read"),
    "incident-b": ("b", "incident:read"),
    "runbook-a": ("a", "incident:read"),
    "linked-a": ("a", "incident:read"),
    "linked-b": ("b", "incident:read"),
    "gh": ("a", "knowledge:read"),
    "wiki": ("default", "knowledge:read"),
    "plain": ("b", "knowledge:read"),
    "draft": ("b", None),
    # quarantined: project untouched
    "orphan": ("default", "system:quarantined"),
    "general-b": ("b", "system:quarantined"),  # no jira connector
    "chat": ("default", "system:quarantined"),
    "old-space": ("default", "system:quarantined"),
    "wrong-ref": ("default", "system:quarantined"),
    "runbook-b": ("default", "system:quarantined"),
}


async def test_dry_run_reports_every_category_and_changes_nothing(app, world) -> None:
    await _exec(app.database, "UPDATE documents SET acl_permission_code=NULL, connector_config_id=NULL")
    await _exec(app.database, "UPDATE documentation_chunks SET acl_permission_code=NULL")
    await _exec(app.database, "UPDATE incidents_chunks SET acl_permission_code=NULL")
    before = await _fingerprint(app, world.org["one"])

    report = await reconcile.reconcile_organization(app.scope, world.org["one"], apply=False)

    assert await _fingerprint(app, world.org["one"]) == before
    reasons = {
        str(world.document[key]): category
        for category, ids in report.documents.items() for key in EXPECTED
        if str(world.document[key]) in ids
    }
    named = {key: reasons.get(str(world.document[key])) for key in EXPECTED}
    assert named["orphan"] == "quarantine:incident_missing"
    assert named["general-b"] == "quarantine:no_connector"
    assert named["chat"] == "quarantine:ambiguous_connectors"
    assert named["old-space"] == "quarantine:owner_disconnected"
    assert named["wrong-ref"] == "quarantine:conflicting_incident_reference"
    assert named["runbook-b"] == "quarantine:stale_action_items"
    assert named["gh"] == named["wiki"] == "external_attributed"
    assert named["draft"] == "proposal_unchanged"
    assert set(report.counts) <= set(reconcile.CATEGORIES)
    assert report.changed > 0
    assert (await reconcile.verify_organization(app.scope, world.org["one"]))[
        "current_published_documents_without_a_permission"
    ] > 0


async def test_apply_attributes_quarantines_and_verifies_clean(app, world, monkeypatch) -> None:
    async def must_not_embed(texts):
        raise AssertionError("reconciliation must not re-embed")

    monkeypatch.setattr(embedding, "embed_texts", must_not_embed)
    other_before = await _fingerprint(app, world.org["two"])
    content = "SELECT document_id, content FROM documentation_chunks ORDER BY document_id, chunk_index"
    content_before = await _fetch(app.database, content)
    count = "SELECT count(*) FROM documents"
    count_before = (await _fetch(app.database, count))[0][0]

    await reconcile.reconcile_organization(app.scope, world.org["one"], apply=True, batch_size=3)

    assert {key: await _state(app, key) for key in EXPECTED} == EXPECTED
    assert set((await reconcile.verify_organization(app.scope, world.org["one"])).values()) == {0}
    assert await _fetch(app.database, content) == content_before
    assert (await _fetch(app.database, count))[0][0] == count_before
    assert await _fingerprint(app, world.org["two"]) == other_before  # another tenant untouched

    again = await reconcile.reconcile_organization(app.scope, world.org["one"], apply=True)
    assert again.changed == 0

    results = await app.call(
        "everyone", lambda s, a: agents_service.search_recent_changes(s, QUERY, a, top_k=100)
    )
    text = "\n".join(r.content for r in results)
    assert "CANARY-A-ROOTCAUSE" in text and "gh" in text
    for hidden in ("CANARY-ORPHAN", f"{QUERY} chat", "CANARY-B-GENERAL", f"{QUERY} old-space"):
        assert hidden not in text


async def test_quarantine_is_lifted_when_the_ambiguity_is_resolved(app, world) -> None:
    await reconcile.reconcile_organization(
        app.scope, world.org["one"], apply=True,
        assignments={"slack": world.document["connector:slack:b"]},
    )
    assert await _state(app, "chat") == ("b", "knowledge:read")
    chunk = await _fetch(
        app.database,
        "SELECT p.name, c.acl_permission_code FROM documentation_chunks c JOIN projects p ON p.id=c.project_id "
        "WHERE c.document_id=$1", world.document["chat"],
    )
    assert tuple(chunk[0]) == ("b", "knowledge:read")


async def test_an_interrupted_run_resumes_and_finishes(app, world, monkeypatch) -> None:
    await _exec(app.database, "UPDATE documents SET acl_permission_code=NULL WHERE organization_id=$1", world.org["one"])
    real = reconcile.retrieval_service.set_document_access
    calls = {"n": 0}

    async def fail_on_fourth(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 4:
            raise ConnectionError("interrupted")
        await real(*args, **kwargs)

    monkeypatch.setattr(reconcile.retrieval_service, "set_document_access", fail_on_fourth)
    with pytest.raises(ConnectionError):
        await reconcile.reconcile_organization(app.scope, world.org["one"], apply=True, batch_size=1)
    stamped = "SELECT count(*) FROM documents WHERE organization_id=$1 AND acl_permission_code IS NOT NULL"
    partial = (await _fetch(app.database, stamped, world.org["one"]))[0][0]
    assert 0 < partial < len(EXPECTED) - 1  # earlier batches committed, the failed one rolled back
    monkeypatch.setattr(reconcile.retrieval_service, "set_document_access", real)

    await reconcile.reconcile_organization(app.scope, world.org["one"], apply=True, batch_size=1)

    assert set((await reconcile.verify_organization(app.scope, world.org["one"])).values()) == {0}


async def test_a_resync_replaces_stale_action_item_text(app, world, monkeypatch) -> None:
    monkeypatch.setattr(runbooks_connector, "session_scope", app.scope)
    await reconcile.reconcile_organization(app.scope, world.org["one"], apply=True)
    async with app.scope() as session:
        job = await ingestion._execute_ingestion_job(
            session, world.document["connector:runbooks:None"], force_full_sync=True
        )
    assert job.status == "succeeded"
    await reconcile.reconcile_organization(app.scope, world.org["one"], apply=True)

    rows = await _fetch(
        app.database,
        "SELECT d.acl_permission_code, c.content, p.name FROM documents d "
        "JOIN documentation_chunks c ON c.document_id=d.id JOIN projects p ON p.id=d.project_id "
        "WHERE d.source='runbooks' AND d.external_id=$1 AND d.superseded_at IS NULL",
        str(world.postmortem["b"]),
    )
    [row] = rows
    assert (row["name"], row["acl_permission_code"]) == ("b", "incident:read")
    assert "Action items" not in row["content"]
    assert not await _fetch(
        app.database,
        "SELECT 1 FROM documentation_chunks c JOIN documents d ON d.id=c.document_id "
        "WHERE d.superseded_at IS NULL AND d.acl_permission_code <> 'system:quarantined' "
        "AND c.content LIKE '%Action items:%'",
    )
    assert set((await reconcile.verify_organization(app.scope, world.org["one"])).values()) == {0}


@pytest.mark.parametrize(
    "argv,host,refused",
    [
        (["--all-orgs"], "db.hosted.example", False),  # a dry run only reads
        (["--all-orgs", "--apply"], "127.0.0.1", True),  # needs --yes
        (["--all-orgs", "--apply", "--yes"], "127.0.0.1", False),
        (["--all-orgs", "--apply", "--yes"], "db.hosted.example", True),
        (["--all-orgs", "--apply", "--yes"], None, True),
    ],
)
async def test_applying_is_explicit_and_local_only(argv, host, refused) -> None:
    assert bool(refusal(parse_args(argv), host)) is refused


async def test_assignments_need_one_organization() -> None:
    with pytest.raises(SystemExit):
        parse_args(["--all-orgs", "--assign", f"slack={uuid.uuid4()}"])
