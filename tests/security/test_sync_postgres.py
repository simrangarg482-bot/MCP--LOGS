"""P4 on real PostgreSQL: real ingestion jobs writing as `ekip_app` -- project
attribution, ACL codes, connector ownership, disconnection and incremental
synchronization. Only the embedding model and the external SaaS fetch are fake.
"""

from __future__ import annotations

import uuid

import pytest

from app.agents import service as agents_service
from app.core.exceptions import ConflictError, NotFoundError
from app.core.knowledge import service as knowledge
from app.core.knowledge.schemas import DocumentProposalCreate
from app.core.tenancy import service as tenancy
from app.core.tenancy.schemas import OrganizationCreate
from app.database.session import set_tenant_context
from app.ingestion import retention
from app.ingestion import service as ingestion
from app.ingestion.connectors import incidents as incidents_connector
from app.ingestion.connectors import runbooks as runbooks_connector
from app.ingestion.schemas import FetchResult, RawDocument
from app.retrieval import embedding
from app.shared.security import encrypt_secret, get_kms
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401
from tests.security.world import QUERY


@pytest.fixture()
def sync(app, monkeypatch):
    """Point the internal connectors' own sessions at the test database, and
    register a fake external connector whose content each test controls.
    """
    monkeypatch.setattr(incidents_connector, "session_scope", app.scope)
    monkeypatch.setattr(runbooks_connector, "session_scope", app.scope)

    class FakeJira:
        source_name = "jira"
        requests_per_second = 1000.0

        def __init__(self) -> None:
            self.items: dict[uuid.UUID, dict[str, str]] = {}
            self.before_return = None

        async def authenticate(self, config):
            return config.connector_config_id

        async def fetch_batch(self, client, *, since, cursor):
            if self.before_return is not None:
                await self.before_return()
            items = [{"id": k, "content": v} for k, v in self.items.get(client, {}).items()]
            return FetchResult(items=items, next_cursor=None, has_more=False)

        def normalize(self, item):
            return RawDocument(source="jira", external_id=item["id"], content=item["content"], title=item["id"])

        async def close(self, client):
            return None

    jira = FakeJira()
    monkeypatch.setitem(ingestion._CONNECTOR_REGISTRY, "jira", jira)

    class Sync:
        fake = jira

        async def run(self, connector_id, *, full=False):
            async with app.scope() as session:
                return await ingestion._execute_ingestion_job(session, connector_id, force_full_sync=full)

        async def connector(self, source="jira", project="a", org="one"):
            async with app.scope() as session:
                secret = await encrypt_secret(get_kms(), "not-a-real-token")
            rows = await _fetch(
                app.database,
                "INSERT INTO connector_configs (organization_id, project_id, source, credential_ref, config, status) "
                "VALUES ($1,$2,$3,$4,'{}','active') RETURNING id",
                app.world.org[org], app.world.project[project] if project else None, source, secret,
            )
            return rows[0][0]

        async def documents(self, external_id):
            return await _fetch(
                app.database,
                "SELECT d.id, d.project_id, d.acl_permission_code, d.connector_config_id, d.version, "
                "d.deleted_at, c.content, c.project_id AS chunk_project, c.acl_permission_code AS chunk_acl "
                "FROM documents d LEFT JOIN documentation_chunks c ON c.document_id=d.id "
                "WHERE d.external_id=$1 AND d.superseded_at IS NULL",
                external_id,
            )

        async def one(self, external_id):
            rows = await self.documents(external_id)
            assert len(rows) == 1, rows
            return rows[0]

        async def disconnect(self, connector_id):
            async with app.scope() as session:
                await set_tenant_context(session, app.world.org["one"])
                await tenancy.disconnect_connector(session, _admin(app), app.world.org["one"], connector_id)

        async def search(self, who="everyone"):
            results = await app.call(
                who, lambda s, a: agents_service.search_recent_changes(s, QUERY, a, top_k=100)
            )
            return "\n".join(r.content for r in results)

    return Sync()


def _admin(app):
    from app.shared.schemas import ActorKind, Identity

    return Identity(
        kind=ActorKind.USER, subject=str(app.world.user["everyone"]),
        organization_id=app.world.org["one"], user_id=app.world.user["everyone"],
        permissions=frozenset({"tenancy:manage"}),
    )


def _marker(label: str) -> tuple[str, str]:
    key = f"{label}-{uuid.uuid4().hex[:6]}"
    return key, f"{QUERY} CANARY-{key}"


# --- ownership and attribution -----------------------------------------------------


async def test_a_synced_document_records_project_permission_and_owner(sync, app) -> None:
    connector = await sync.connector(project="a")
    key, text = _marker("own")
    sync.fake.items[connector] = {key: text}

    job = await sync.run(connector)

    row = await sync.one(key)
    assert job.status == "succeeded" and job.documents_processed == 1
    assert (row["project_id"], row["chunk_project"]) == (app.world.project["a"],) * 2
    assert (row["acl_permission_code"], row["chunk_acl"]) == ("knowledge:read",) * 2
    assert row["connector_config_id"] == connector
    assert text in await sync.search()  # stamping a code does not hide it before enforcement


async def test_a_connector_in_another_project_can_neither_move_nor_overwrite(sync, app) -> None:
    owner = await sync.connector(project="a")
    intruder = await sync.connector(project="b")
    key, text = _marker("clash")
    sync.fake.items[owner] = {key: text}
    await sync.run(owner)

    for content in (text, text + " CHANGED-BY-B"):
        sync.fake.items[intruder] = {key: content}
        job = await sync.run(intruder, full=True)
        assert (job.items_conflicted, job.documents_processed) == (1, 0)
        row = await sync.one(key)
        assert (row["project_id"], row["connector_config_id"], row["content"]) == (
            app.world.project["a"], owner, text,
        )


async def test_a_second_connector_of_the_same_project_may_update_but_not_take_over(sync, app) -> None:
    owner = await sync.connector(project="a")
    other = await sync.connector(project="a")
    key, text = _marker("same")
    sync.fake.items[owner] = {key: text}
    await sync.run(owner)
    sync.fake.items[other] = {key: text + " newer"}

    await sync.run(other)

    row = await sync.one(key)
    assert (row["content"], row["connector_config_id"], row["version"]) == (text + " newer", owner, 2)


async def test_disconnecting_hides_only_that_connectors_documents_at_once(sync, app) -> None:
    gone = await sync.connector(project="a")
    stays = await sync.connector(project="a")
    gone_key, gone_text = _marker("gone")
    stay_key, stay_text = _marker("stay")
    sync.fake.items = {gone: {gone_key: gone_text}, stays: {stay_key: stay_text}}
    await sync.run(gone)
    await sync.run(stays)

    await sync.disconnect(gone)

    row = await sync.one(gone_key)
    assert (row["acl_permission_code"], row["chunk_acl"]) == ("system:quarantined",) * 2
    found = await sync.search()
    assert gone_text not in found and stay_text in found
    with pytest.raises(NotFoundError):
        await app.call("everyone", knowledge.get_document, app.world.org["one"], row["id"])

    # background cleanup removes exactly the disconnected connector's documents
    await retention.cleanup_connector_documents(app.scope, app.world.org["one"], gone)
    assert (await sync.one(gone_key))["deleted_at"] is not None
    assert (await sync.one(stay_key))["deleted_at"] is None


async def test_another_connector_takes_over_after_the_owner_is_disconnected(sync, app) -> None:
    owner = await sync.connector(project="a")
    heir = await sync.connector(project="b")
    key, text = _marker("heir")
    sync.fake.items = {owner: {key: text}, heir: {key: text}}
    await sync.run(owner)
    await sync.disconnect(owner)

    await sync.run(heir)

    row = await sync.one(key)
    assert (row["project_id"], row["chunk_project"], row["connector_config_id"]) == (
        app.world.project["b"], app.world.project["b"], heir,
    )
    assert row["acl_permission_code"] == "knowledge:read" and row["content"] == text


async def test_a_job_already_running_writes_nothing_after_a_disconnect(sync, app) -> None:
    connector = await sync.connector(project="a")
    key, text = _marker("race")
    sync.fake.items[connector] = {key: text}

    async def disconnect_while_fetching():
        await sync.disconnect(connector)

    sync.fake.before_return = disconnect_while_fetching
    await sync.run(connector)
    sync.fake.before_return = None

    assert await sync.documents(key) == []
    status = await _fetch(app.database, "SELECT status FROM connector_configs WHERE id=$1", connector)
    assert status[0]["status"] == "disconnected"


async def test_unchanged_content_is_re_attributed_without_re_embedding(sync, app, monkeypatch) -> None:
    connector = await sync.connector(project="a")
    key, text = _marker("move")
    sync.fake.items[connector] = {key: text}
    await sync.run(connector)
    row = await sync.one(key)
    # what an older version left behind: wrong project, no code, no owner
    for table, column in (("documents", "id"), ("documentation_chunks", "document_id")):
        await _exec(
            app.database,
            f"UPDATE {table} SET project_id=$2, acl_permission_code=NULL WHERE {column}=$1",
            row["id"], app.world.project["default"],
        )
    await _exec(app.database, "UPDATE documents SET connector_config_id=NULL WHERE id=$1", row["id"])
    others = await _fetch(app.database, "SELECT id FROM connector_configs WHERE source='jira' AND id<>$1", connector)
    for other in others:
        await _exec(app.database, "UPDATE connector_configs SET status='disconnected' WHERE id=$1", other["id"])

    async def must_not_embed(texts):
        raise AssertionError("unchanged content must not be embedded again")

    monkeypatch.setattr(embedding, "embed_texts", must_not_embed)
    job = await sync.run(connector, full=True)

    fixed = await sync.one(key)
    assert job.status == "succeeded" and job.documents_processed == 1
    assert (fixed["id"], fixed["version"]) == (row["id"], 1)
    assert (fixed["project_id"], fixed["chunk_project"]) == (app.world.project["a"],) * 2
    assert (fixed["chunk_acl"], fixed["connector_config_id"]) == ("knowledge:read", connector)


async def test_an_unowned_row_is_not_moved_between_rival_connectors(sync, app) -> None:
    first = await sync.connector(project="a")
    await sync.connector(project="b")
    key, text = _marker("legacy")
    sync.fake.items[first] = {key: text}
    await sync.run(first)
    row = await sync.one(key)
    await _exec(
        app.database, "UPDATE documents SET connector_config_id=NULL, project_id=$2 WHERE id=$1",
        row["id"], app.world.project["default"],
    )

    job = await sync.run(first, full=True)

    assert job.items_conflicted == 1
    assert (await sync.one(key))["project_id"] == app.world.project["default"]


# --- internal sources and synchronization ----------------------------------------


async def _new_organization(app) -> tuple[uuid.UUID, uuid.UUID]:
    slug = f"sync-{uuid.uuid4().hex[:8]}"
    async with app.scope() as session:
        organization = await tenancy.create_organization(session, OrganizationCreate(name=slug, slug=slug))
    await _exec(app.database, "UPDATE organizations SET status='active' WHERE id=$1", organization.id)
    project = await _fetch(
        app.database,
        "INSERT INTO projects (organization_id, name, is_default) VALUES ($1,'p',false) RETURNING id",
        organization.id,
    )
    return organization.id, project[0]["id"]


async def _connectors(app, organization_id) -> dict[str, tuple[uuid.UUID, str]]:
    rows = await _fetch(
        app.database, "SELECT id, source, status FROM connector_configs WHERE organization_id=$1", organization_id
    )
    return {r["source"]: (r["id"], r["status"]) for r in rows}


async def _incident(app, organization_id, project_id, text, age="1 day") -> uuid.UUID:
    rows = await _fetch(
        app.database,
        "INSERT INTO incidents (organization_id, project_id, title, description, status, severity, reported_by, "
        f"created_at, updated_at) VALUES ($1,$2,$3,$3,'closed','low',$4, now()-interval '{age}', "
        f"now()-interval '{age}') RETURNING id",
        organization_id, project_id, text, app.world.user["everyone"],
    )
    return rows[0]["id"]


async def test_new_organizations_get_active_internal_connectors_once(sync, app) -> None:
    organization_id, _ = await _new_organization(app)
    created = await _connectors(app, organization_id)
    assert {s: status for s, (_, status) in created.items()} == {"incidents": "active", "runbooks": "active"}

    await _exec(app.database, "UPDATE connector_configs SET status='disconnected' WHERE id=$1", created["runbooks"][0])
    async with app.scope() as session:
        await set_tenant_context(session, organization_id)
        assert await tenancy.provision_internal_connectors(session, organization_id) == []
    assert len(await _connectors(app, organization_id)) == 2  # a disconnected one is not recreated


async def test_a_postmortem_approved_after_a_sync_is_picked_up(sync, app) -> None:
    organization_id, project_id = await _new_organization(app)
    runbooks = (await _connectors(app, organization_id))["runbooks"][0]
    incident = await _incident(app, organization_id, project_id, "t")
    key, text = _marker("late")
    postmortem = (await _fetch(
        app.database,
        "INSERT INTO postmortems (organization_id, incident_id, status, root_cause, action_items, generated_by, "
        "created_at, updated_at) VALUES ($1,$2,'draft',$3,'[]','user:x', now()-interval '1 day', "
        "now()-interval '1 day') RETURNING id",
        organization_id, incident, text,
    ))[0]["id"]
    first = await sync.run(runbooks)
    assert first.status == "succeeded" and await sync.documents(str(postmortem)) == []
    watermark = await _fetch(
        app.database,
        "SELECT c.last_synced_at <= j.started_at AS ok FROM connector_configs c "
        "JOIN ingestion_jobs j ON j.id=$2 WHERE c.id=$1",
        runbooks, first.id,
    )
    assert watermark[0]["ok"], "the watermark must not be later than the start of the sync"

    await _exec(app.database, "UPDATE postmortems SET status='approved', updated_at=now() WHERE id=$1", postmortem)
    await sync.run(runbooks)

    row = await sync.one(str(postmortem))
    assert (row["project_id"], row["acl_permission_code"], row["connector_config_id"]) == (
        project_id, "incident:read", runbooks,
    )


async def test_rows_changing_between_pages_are_not_skipped(sync, app, monkeypatch) -> None:
    organization_id, project_id = await _new_organization(app)
    connector = (await _connectors(app, organization_id))["incidents"][0]
    ids = [await _incident(app, organization_id, project_id, f"i{n}", age=f"{10 - n} days") for n in range(5)]
    monkeypatch.setattr(incidents_connector, "_PAGE_SIZE", 2)
    real = incidents_connector.incidents_reads.list_incidents_for_ingestion
    pages = []

    async def touch_first_item_after_first_page(session, org, **kwargs):
        rows = await real(session, org, **kwargs)
        pages.append(len(rows))
        if len(pages) == 1:
            # an already-read row moves to the end: an offset cursor would now skip one
            await _exec(app.database, "UPDATE incidents SET updated_at=now() WHERE id=$1", ids[0])
        return rows

    monkeypatch.setattr(
        incidents_connector.incidents_reads, "list_incidents_for_ingestion", touch_first_item_after_first_page
    )
    job = await sync.run(connector)

    assert job.status == "succeeded" and len(pages) >= 3
    indexed = await _fetch(
        app.database,
        "SELECT external_id, project_id, acl_permission_code FROM documents "
        "WHERE organization_id=$1 AND source='incidents' AND superseded_at IS NULL",
        organization_id,
    )
    assert {r["external_id"] for r in indexed} == {str(i) for i in ids}
    assert {(r["project_id"], r["acl_permission_code"]) for r in indexed} == {(project_id, "incident:read")}


# --- published documents and database keys ------------------------------------------


async def _publish(app, **fields):
    proposal = await app.call(
        "everyone", knowledge.propose_document, app.world.org["one"],
        DocumentProposalCreate(title="t", content=_marker("pub")[1], **fields),
    )
    return proposal


async def test_publishing_stamps_the_required_permission(app) -> None:
    for fields, project, code in (
        ({"project_id": app.world.project["b"]}, "b", "knowledge:read"),
        ({"source_incident_id": app.world.incident["b"]}, "b", "incident:read"),
    ):
        proposal = await _publish(app, **fields)
        await app.call("everyone", knowledge.publish_document, app.world.org["one"], proposal.id)
        row = (await _fetch(
            app.database,
            "SELECT d.project_id, d.acl_permission_code, c.project_id AS cp, c.acl_permission_code AS ca "
            "FROM documents d JOIN documentation_chunks c ON c.document_id=d.id WHERE d.id=$1",
            proposal.id,
        ))[0]
        assert tuple(row) == (app.world.project[project], code) * 2


async def test_a_document_about_a_missing_incident_cannot_be_published(app) -> None:
    proposal = await _publish(app, source_incident_id=app.world.incident["a"])
    await _exec(
        app.database, "UPDATE document_metadata SET value=$2 WHERE document_id=$1 AND key='source_incident_id'",
        proposal.id, str(uuid.uuid4()),
    )
    with pytest.raises(ConflictError):
        await app.call("everyone", knowledge.publish_document, app.world.org["one"], proposal.id)


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO incidents (organization_id, project_id, title, description, status, severity, reported_by) "
        "VALUES ($1,$2,'t','d','open','low',$3)",
        "INSERT INTO documents (organization_id, project_id, source, external_id, content_hash, status, version) "
        "VALUES ($1,$2,'x',$3::text,'h','published',1)",
        "INSERT INTO connector_configs (organization_id, project_id, source, credential_ref, config, status) "
        "VALUES ($1,$2,'x',$3::text,'{}','active')",
    ],
)
async def test_the_database_refuses_another_organizations_project(app, statement) -> None:
    with pytest.raises(Exception, match="same_org"):
        reporter = app.world.user["everyone"]
        await _exec(
            app.database, statement, app.world.org["one"], app.world.project["c"],
            reporter if "reported_by" in statement else str(reporter),
        )
