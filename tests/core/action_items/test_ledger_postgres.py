"""The Prevention Ledger on REAL Postgres, in a throw-away database on a LOCAL
server: migration `a9d3c6e1f4b7`, the legacy backfill, database-level
guarantees, the real services run as the least-privileged `ekip_app` role (so
row-level security applies), and reminder delivery.

Skipped unless `EKIP_TEST_POSTGRES_URL` points at a local superuser connection
and `EKIP_APP_ROLE_PASSWORD` is set (same contract as the other `*_postgres`
tests). The tests share one database and run in file order.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import date, timedelta

import asyncpg
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.action_items import backfill, reminders
from app.core.action_items import service as ledger
from app.core.action_items.schemas import ActionItemCreate, ActionItemFilter, ActionItemPatch
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    OrganizationSuspendedError,
    PermissionDeniedError,
    ValidationError,
)
from app.core.incidents import service as incidents
from app.core.incidents.schemas import ActionItem, IncidentCreate, IncidentFilter, PostmortemUpdate
from app.core.privacy import service as privacy
from app.core.users import service as users_service
from app.database.session import set_tenant_context
from app.shared.config.settings import get_settings
from app.shared.email.messages import EmailDeliveryError
from app.shared.schemas import Identity
from tests.database.test_roles_migration_postgres import (  # noqa: F401  (helpers + skip mark)
    _SUPER_URL,
    _alembic,
    _dsn,
    _exec,
    _fetch,
    _parts,
    pytestmark,
)

_PREVIOUS = "d3b7f1a9c5e2"
_REVISION = "a9d3c6e1f4b7"
_GUC = "app.current_organization_id"
TODAY = date.today()

_PEOPLE = {
    # name: (organization, permissions)
    "alice": ("a", ("incident:read", "incident:write", "postmortem:write")),
    "rita": ("a", ("incident:read", "postmortem:approve")),
    "olive": ("a", ("incident:read",)),
    "vic": ("a", ("incident:read",)),
    "nobody": ("a", ("observability:read",)),
    # Org-wide rights, but a restrictive membership on project P2.
    "eve": ("a", ("incident:read", "incident:write", "postmortem:write", "postmortem:approve")),
    "dee": ("a", ("incident:read",)),
    "admin": ("a", ("tenancy:manage",)),
    "bob": ("b", ("incident:read", "incident:write", "postmortem:write", "postmortem:approve")),
}


class World:
    """Ids seeded as superuser, shared by every test."""

    def __init__(self) -> None:
        self.org: dict[str, uuid.UUID] = {}
        self.project: dict[str, uuid.UUID] = {}
        self.user: dict[str, uuid.UUID] = {}
        self.legacy: dict[str, uuid.UUID] = {}
        self.legacy_incident: dict[str, uuid.UUID] = {}
        self.items: dict[str, uuid.UUID] = {}


async def _seed(database: str) -> World:
    world = World()
    conn = await asyncpg.connect(_dsn(database))
    try:
        for side in ("a", "b"):
            world.org[side] = await conn.fetchval(
                "INSERT INTO organizations (name, slug, status) VALUES ($1,$2,'active') RETURNING id",
                f"Org {side}",
                f"org-{side}",
            )
        for name, side, default in (("p1", "a", True), ("p2", "a", False), ("q", "b", True)):
            world.project[name] = await conn.fetchval(
                "INSERT INTO projects (organization_id, name, is_default) VALUES ($1,$2,$3) RETURNING id",
                world.org[side],
                name,
                default,
            )

        async def role(org: uuid.UUID, name: str, permissions: tuple[str, ...]) -> uuid.UUID:
            role_id = await conn.fetchval(
                "INSERT INTO roles (organization_id, name) VALUES ($1,$2) RETURNING id", org, name
            )
            for code in permissions:
                await conn.execute(
                    "INSERT INTO permissions (code) VALUES ($1) ON CONFLICT (code) DO NOTHING", code
                )
                await conn.execute(
                    "INSERT INTO role_permissions SELECT $1, id FROM permissions WHERE code=$2",
                    role_id,
                    code,
                )
            return role_id

        for name, (side, permissions) in _PEOPLE.items():
            world.user[name] = await conn.fetchval(
                "INSERT INTO users (email, display_name, is_active, email_verified_at) "
                "VALUES ($1,$2,true,now()) RETURNING id",
                f"{name}@example.test",
                name.title(),
            )
            role_id = await role(world.org[side], f"role-{name}", permissions)
            await conn.execute(
                "INSERT INTO user_roles (user_id, organization_id, role_id) VALUES ($1,$2,$3)",
                world.user[name],
                world.org[side],
                role_id,
            )
        restricted = await role(world.org["a"], "p2-restricted", ("observability:read",))
        await conn.execute(
            "INSERT INTO project_memberships (user_id, project_id, role_id) VALUES ($1,$2,$3)",
            world.user["eve"],
            world.project["p2"],
            restricted,
        )
        await conn.execute(
            "INSERT INTO organization_member_states (organization_id, user_id, status, member_epoch) "
            "VALUES ($1,$2,'deactivated',1)",
            world.org["a"],
            world.user["dee"],
        )

        async def legacy(key: str, project: str, side: str, status: str, items, incident=None):
            if incident is None:
                incident = await conn.fetchval(
                    "INSERT INTO incidents (organization_id, project_id, title, description, status, "
                    "severity, reported_by) VALUES ($1,$2,$3,'d','resolved','high',$4) RETURNING id",
                    world.org[side],
                    world.project[project],
                    f"legacy {key}",
                    world.user["alice" if side == "a" else "bob"],
                )
            world.legacy_incident[key] = incident
            world.legacy[key] = await conn.fetchval(
                "INSERT INTO postmortems (organization_id, incident_id, status, root_cause, "
                "action_items, generated_by) VALUES ($1,$2,$3,'rc',$4::jsonb,'agent:postmortem_agent') "
                "RETURNING id",
                world.org[side],
                incident,
                status,
                json.dumps(items),
            )

        await legacy("approved", "p1", "a", "approved", [
            {"description": "Add config validation", "owner": "Payments team", "status": "open"},
            {"description": "Add alert", "owner": None, "status": "in_progress"},
            {"description": "L" * 5000, "owner": None, "status": "done"},
        ])
        await legacy("draft", "p2", "a", "draft", [
            {"description": "Draft item", "owner": None, "status": "open"},
            {"description": "", "owner": None, "status": "open"},
        ])
        await legacy("broken", "p1", "a", "approved", [
            {"description": "fine", "owner": None, "status": "open"},
            {"description": "bad", "owner": None, "status": "someday"},
        ])
        await legacy("dup1", "p1", "a", "approved", [{"description": "dup one", "status": "open"}])
        await legacy(
            "dup2", "p1", "a", "draft", [{"description": "dup two", "status": "open"}],
            incident=world.legacy_incident["dup1"],
        )
        await legacy("empty", "p1", "a", "approved", [])
        await legacy("orgb", "q", "b", "approved", [{"description": "B only", "status": "open"}])
    finally:
        await conn.close()
    return world


@pytest.fixture(scope="module")
def env():
    name = f"ekip_ledger_{uuid.uuid4().hex[:8]}"

    async def run(sql: str) -> None:
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(sql)
        finally:
            await conn.close()

    asyncio.run(run(f'CREATE DATABASE "{name}"'))
    try:
        before = _alembic(name, "upgrade", _PREVIOUS)
        assert before.returncode == 0, before.stderr[-3000:]
        world = asyncio.run(_seed(name))
        snapshot = asyncio.run(_postmortem_snapshot(name))
        after = _alembic(name, "upgrade", _REVISION)
        assert after.returncode == 0, after.stderr[-3000:]
        yield name, world, snapshot
    finally:
        asyncio.run(run(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


async def _postmortem_snapshot(database: str):
    rows = await _fetch(
        database,
        "SELECT id, status, action_items::text AS items, updated_at FROM postmortems ORDER BY id",
    )
    return [tuple(row.values()) for row in rows]


@pytest.fixture()
def ledger_on(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "action_ledger_enabled", True)
    monkeypatch.setattr(settings, "action_item_reminders_enabled", True)


class App:
    """Sessions as the application role, tenant context set, commit on success."""

    def __init__(self, database: str, world: World) -> None:
        parts = _parts(_SUPER_URL)
        url = (
            f"postgresql+asyncpg://ekip_app:{os.environ['EKIP_APP_ROLE_PASSWORD']}"
            f"@{parts.hostname}:{parts.port}/{database}"
        )
        self.engine = create_async_engine(url, connect_args={"ssl": False})
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.world = world

    @asynccontextmanager
    async def scope(self):
        async with self.sessions() as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    async def call(self, who: str, function, *args, **kwargs):
        """`function(session, identity, *args)` as `who`, in one transaction."""
        side = _PEOPLE[who][0]
        async with self.scope() as session:
            await set_tenant_context(session, self.world.org[side])
            if who == "dee":
                raise AssertionError("a deactivated member cannot obtain an identity")
            actor = await users_service.resolve_identity(
                session, self.world.user[who], self.world.org[side]
            )
            return await function(session, actor, *args, **kwargs)

    def org(self, who: str) -> uuid.UUID:
        return self.world.org[_PEOPLE[who][0]]


def run_with_app(env, scenario) -> None:
    database, world, _snapshot = env

    async def main():
        app = App(database, world)
        try:
            await scenario(app, world, database)
        finally:
            await app.engine.dispose()

    asyncio.run(main())


# --- migration ------------------------------------------------------------------


def test_migration_is_additive_and_forces_rls(env) -> None:
    database, _world, snapshot = env

    async def check():
        assert await _postmortem_snapshot(database) == snapshot  # existing data untouched
        flags = await _fetch(
            database,
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname IN ('action_items','action_item_events') ORDER BY relname",
        )
        assert [(r[0], r[1], r[2]) for r in flags] == [
            ("action_item_events", True, True),
            ("action_items", True, True),
        ]
        grants = await _fetch(
            database,
            "SELECT privilege_type FROM information_schema.role_table_grants "
            "WHERE grantee='ekip_app' AND table_name='action_item_events'",
        )
        assert sorted(r[0] for r in grants) == ["INSERT", "SELECT"]  # history is append-only
        assert (await _fetch(database, "SELECT count(*) FROM action_items"))[0][0] == 0

    asyncio.run(check())


# --- backfill -------------------------------------------------------------------


async def _run_backfill(app: App, world: World, *, apply: bool, **kwargs):
    report = backfill.BackfillReport(applied=apply)
    for side in ("a", "b"):
        await backfill.backfill_organization(
            app.scope, world.org[side], apply=apply, report=report, **kwargs
        )
    return report


def test_backfill_dry_run_apply_and_rerun(env) -> None:
    async def scenario(app, world, database):
        dry = await _run_backfill(app, world, apply=False)
        assert (await _fetch(database, "SELECT count(*) FROM action_items"))[0][0] == 0
        assert (dry.migrated, dry.rows_created) == (5, 7)

        report = await _run_backfill(app, world, apply=True)
        assert (report.postmortems_seen, report.migrated, report.rows_created) == (7, 5, 7)
        assert report.without_items == 1
        assert report.unreadable == [world.legacy["broken"]]
        assert report.failed == []
        assert report.duplicate_incidents == {
            world.legacy_incident["dup1"]: sorted([world.legacy["dup1"], world.legacy["dup2"]])
        }
        assert not report.clean  # the unreadable postmortem is surfaced, not swallowed

        # all or nothing for unreadable JSON; blank draft item gets no row
        counts = {
            r[0]: r[1]
            for r in await _fetch(
                database, "SELECT postmortem_id, count(*) FROM action_items GROUP BY 1"
            )
        }
        assert counts.get(world.legacy["broken"]) is None
        assert counts[world.legacy["draft"]] == 1
        rows = await _fetch(
            database,
            "SELECT position, description, status, owner_label, owner_user_id, completed_at, origin, "
            "project_id, organization_id FROM action_items WHERE postmortem_id=$1 ORDER BY position",
            world.legacy["approved"],
        )
        assert [(r["position"], r["status"]) for r in rows] == [
            (0, "open"), (1, "in_progress"), (2, "done"),
        ]
        assert rows[0]["owner_label"] == "Payments team" and rows[0]["owner_user_id"] is None
        assert rows[2]["description"] == "L" * 5000  # nothing truncated
        assert rows[2]["completed_at"] is None  # unknown stays unknown
        assert {r["origin"] for r in rows} == {"backfill"}
        assert {r["project_id"] for r in rows} == {world.project["p1"]}

        # postmortems are never modified, and a second run changes nothing
        assert await _postmortem_snapshot(database) == env[2]
        again = await _run_backfill(app, world, apply=True)
        assert (again.migrated, again.rows_created, again.already_present) == (0, 0, 5)
        assert (await _fetch(database, "SELECT count(*) FROM action_items"))[0][0] == 7
        assert again.mismatched == []

    run_with_app(env, scenario)


# --- database-level guarantees ---------------------------------------------------


def test_constraints_and_row_level_security(env) -> None:
    database, world, _ = env
    insert = (
        "INSERT INTO action_items (organization_id, project_id, incident_id, postmortem_id, position, "
        "description, status, origin, created_by, cancelled_reason) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,'manual','t',$8)"
    )
    good = [
        world.org["a"], world.project["p1"], world.legacy_incident["approved"],
        world.legacy["approved"], 50, "x", "open", None,
    ]

    def variant(**changes):
        keys = ["org", "project", "incident", "postmortem", "position", "description", "status", "reason"]
        values = dict(zip(keys, good, strict=True))
        values.update(changes)
        return [values[k] for k in keys]

    async def check():
        conn = await asyncpg.connect(_dsn(database))
        try:
            for bad, error in (
                # another organization's incident, wrong project, another incident's postmortem
                (variant(org=world.org["b"]), asyncpg.ForeignKeyViolationError),
                (variant(project=world.project["p2"]), asyncpg.ForeignKeyViolationError),
                (variant(postmortem=world.legacy["draft"]), asyncpg.ForeignKeyViolationError),
                (variant(incident=uuid.uuid4()), asyncpg.ForeignKeyViolationError),
                (variant(status="someday"), asyncpg.CheckViolationError),
                (variant(description="   "), asyncpg.CheckViolationError),
                (variant(status="cancelled"), asyncpg.CheckViolationError),
                (variant(position=0), asyncpg.UniqueViolationError),
            ):
                with pytest.raises(error):
                    await conn.execute(insert, *bad)
            event = (
                "INSERT INTO action_item_events (organization_id, action_item_id, event_type, actor, changes) "
                "SELECT $1, id, 'x', 't', '{}' FROM action_items WHERE organization_id=$2 LIMIT 1"
            )
            with pytest.raises(asyncpg.ForeignKeyViolationError):
                await conn.execute(event, world.org["b"], world.org["a"])
        finally:
            await conn.close()

        app_dsn = _dsn(database).replace(
            f"{_parts(_SUPER_URL).username}:{_parts(_SUPER_URL).password or ''}@",
            f"ekip_app:{os.environ['EKIP_APP_ROLE_PASSWORD']}@",
        )

        async def as_app(org, sql, *params):
            conn = await asyncpg.connect(app_dsn)
            try:
                async with conn.transaction():
                    if org is not None:
                        await conn.execute("SELECT set_config($1,$2,true)", _GUC, str(org))
                    return await conn.fetch(sql, *params)
            finally:
                await conn.close()

        for table in ("action_items", "action_item_events"):
            mine = await as_app(world.org["b"], f"SELECT DISTINCT organization_id FROM {table}")
            assert [r[0] for r in mine] == [world.org["b"]]
            assert await as_app(None, f"SELECT 1 FROM {table}") == []
            assert await as_app(uuid.uuid4(), f"SELECT 1 FROM {table}") == []
        # cannot write for, or touch, another tenant
        with pytest.raises(asyncpg.PostgresError, match="row-level security"):
            await as_app(
                world.org["b"], insert + " RETURNING id", *variant(position=51)
            )
        assert await as_app(
            world.org["b"],
            "UPDATE action_items SET description='hijacked' WHERE organization_id=$1 RETURNING id",
            world.org["a"],
        ) == []
        # the application role cannot rewrite or erase history
        for statement in ("UPDATE action_item_events SET actor='x'", "DELETE FROM action_item_events"):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await as_app(world.org["a"], statement)

    asyncio.run(check())


# --- the services, as the application role -----------------------------------------


async def _new_postmortem(app: App, world: World, items, *, project="p1", title="checkout 500s"):
    incident = await app.call(
        "alice", incidents.create_incident, world.org["a"],
        IncidentCreate(title=title, description="d", severity="high", project_id=world.project[project]),
    )
    async with app.scope() as session:
        await set_tenant_context(session, world.org["a"])
        agent = Identity.for_agent("postmortem_agent", world.org["a"])
        postmortem = await incidents.create_postmortem(
            session, agent, world.org["a"], incident.id, root_cause="rc", action_items=items
        )
    return incident, postmortem


def test_lifecycle_permissions_history_and_isolation(env, ledger_on) -> None:
    async def scenario(app, world, database):
        org = world.org["a"]
        incident, postmortem = await _new_postmortem(
            app, world,
            [ActionItem(description="Validate config"), ActionItem(description="Add alert")],
        )
        first, second = postmortem.action_items
        assert first.id and second.id and first.status == "open"

        # draft editing: ids are preserved, owners validated, blank rows tolerated
        def draft(**first_changes):
            return PostmortemUpdate(action_items=[
                {"id": str(first.id), "description": "Validate config at deploy", "status": "open", **first_changes},
                {"description": "", "status": "open"},
                {"description": "Write runbook", "status": "open"},
            ])

        for bad_owner in ("nobody", "dee", "bob"):
            with pytest.raises(ValidationError) as invalid:
                await app.call("alice", incidents.update_postmortem, org, postmortem.id,
                               draft(owner_user_id=str(world.user[bad_owner])))
            assert invalid.value.error_code == "action_item.invalid_owner"
        for changes, code in (
            ({"external_ticket_url": "http://tickets.test/1"}, "action_item.invalid_url"),
            ({"status": "cancelled"}, "action_item.cancel_requires_approval"),
            ({"description": "x" * 2001}, "action_item.description_too_long"),
        ):
            with pytest.raises(ValidationError) as invalid:
                await app.call("alice", incidents.update_postmortem, org, postmortem.id, draft(**changes))
            assert invalid.value.error_code == code

        due = TODAY + timedelta(days=10)
        edited = await app.call(
            "alice", incidents.update_postmortem, org, postmortem.id,
            draft(owner_user_id=str(world.user["olive"]), due_date=due.isoformat(),
                  external_ticket_url="https://tickets.test/OPS-1"),
        )
        assert [i.description for i in edited.action_items] == ["Validate config at deploy", "", "Write runbook"]
        assert edited.action_items[0].id == first.id and edited.action_items[1].id is None
        # an older client sends no ids or new fields: nothing is lost
        legacy_save = await app.call(
            "alice", incidents.update_postmortem, org, postmortem.id,
            PostmortemUpdate(action_items=[
                {"description": "Validate config at deploy", "owner": None, "status": "open"},
                {"description": "Write runbook", "owner": None, "status": "open"},
            ]),
        )
        assert legacy_save.action_items[0].id == first.id
        assert legacy_save.action_items[0].owner_user_id == world.user["olive"]
        assert legacy_save.action_items[0].due_date == due
        # the dropped draft item is gone
        assert not await _fetch(database, "SELECT 1 FROM action_items WHERE id=$1", second.id)

        # drafts are not ledger items yet
        draft_view = await app.call("alice", ledger.get_item, first.id)
        assert draft_view.tracked is False and draft_view.allowed_statuses == [] and not draft_view.can_edit
        with pytest.raises(NotFoundError):
            await app.call("olive", ledger.get_item, first.id)  # no write/approve: not visible
        with pytest.raises(ConflictError):
            await app.call("alice", ledger.update_item, first.id,
                           ActionItemPatch(expected_version=draft_view.version, status="done"))

        approved = await app.call("rita", incidents.approve_postmortem, org, postmortem.id)
        assert approved.status == "approved" and [i.id for i in approved.action_items][0] == first.id
        with pytest.raises(ConflictError):  # the postmortem itself stays closed
            await app.call("alice", incidents.update_postmortem, org, postmortem.id,
                           PostmortemUpdate(root_cause="rewritten"))

        # --- follow-through after approval ---
        owner_view = await app.call("olive", ledger.get_item, first.id)
        assert owner_view.tracked and owner_view.owner.display_name == "Olive"
        assert owner_view.allowed_statuses == ["in_progress", "done"] and not owner_view.can_edit
        viewer_view = await app.call("vic", ledger.get_item, first.id)
        assert viewer_view.allowed_statuses == [] and not viewer_view.can_edit

        async def patch(who, item_id=first.id, **changes):
            if "expected_version" not in changes:
                current = await app.call("alice", ledger.get_item, item_id)
                changes["expected_version"] = current.version
            return await app.call(who, ledger.update_item, item_id, ActionItemPatch(**changes))

        with pytest.raises(PermissionDeniedError):
            await patch("vic", status="done")
        with pytest.raises(PermissionDeniedError):
            await patch("olive", description="owner may not edit text")
        started = await patch("olive", status="in_progress")
        assert started.status == "in_progress" and started.version == owner_view.version + 1
        with pytest.raises(ConflictError) as stale:
            await patch("olive", status="done", expected_version=owner_view.version)
        assert stale.value.error_code == "action_item.version_conflict"

        done = await patch("olive", status="done")
        assert done.completed_at is not None
        with pytest.raises(PermissionDeniedError):
            await patch("olive", status="open")  # reopening needs postmortem:write
        for target in ("in_progress", "cancelled"):
            with pytest.raises(ConflictError) as invalid:
                await patch("rita", status=target, cancelled_reason="r" if target == "cancelled" else None)
            assert invalid.value.error_code == "action_item.invalid_transition"
        reopened = await patch("alice", status="open")
        assert reopened.status == "open" and reopened.completed_at is None

        edited_item = await patch(
            "alice", description="Validate every config key", due_date=TODAY - timedelta(days=1),
            owner_user_id=world.user["vic"],
        )
        assert edited_item.is_overdue and edited_item.owner.display_name == "Vic"
        with pytest.raises(ValidationError):
            await patch("alice", owner_user_id=world.user["dee"])

        # cancellation: approval permission AND a reason
        with pytest.raises(PermissionDeniedError):
            await patch("alice", status="cancelled", cancelled_reason="not doing it")
        with pytest.raises(ValidationError) as missing:
            await patch("rita", status="cancelled", cancelled_reason="   ")
        assert missing.value.error_code == "action_item.reason_required"
        with pytest.raises(ValidationError):
            await patch("rita", cancelled_reason="reason without cancelling")
        with pytest.raises(PermissionDeniedError):
            await patch("rita", description="approvers do not edit")
        cancelled = await patch("rita", status="cancelled", cancelled_reason="Superseded by OPS-9")
        assert cancelled.cancelled_reason == "Superseded by OPS-9" and not cancelled.is_overdue
        with pytest.raises(ConflictError):
            await patch("alice", description="editing a cancelled item")

        # the JSON mirror omits cancelled items; the ledger-aware read includes them
        mirror = json.loads(
            (await _fetch(database, "SELECT action_items::text FROM postmortems WHERE id=$1", postmortem.id))[0][0]
        )
        assert [m["description"] for m in mirror] == ["Write runbook"]
        shown = await app.call("vic", incidents.get_postmortem, org, postmortem.id)
        assert sorted(i.status for i in shown.action_items) == ["cancelled", "open"]

        restored = await patch("rita", status="open")
        assert restored.cancelled_reason is None

        added = await app.call(
            "alice", ledger.add_item, postmortem.id,
            ActionItemCreate(description="Follow-up found later", due_date=TODAY + timedelta(days=2)),
        )
        assert added.tracked and added.status == "open"
        for who in ("vic", "rita"):
            with pytest.raises(PermissionDeniedError):
                await app.call(who, ledger.add_item, postmortem.id, ActionItemCreate(description="no"))

        # --- history and audit ---
        history = await app.call("vic", ledger.get_history, first.id)
        types = [event.event_type for event in reversed(history)]
        for expected in ("created", "updated", "status_changed", "reopened", "cancelled"):
            assert expected in types
        cancel_event = next(e for e in history if e.event_type == "cancelled")
        assert cancel_event.changes["cancelled_reason"]["to"] == "Superseded by OPS-9"
        assert cancel_event.actor_name == "Rita"
        assert any("description" in e.changes and "due_date" in e.changes for e in history)
        audit = await _fetch(
            database,
            "SELECT action, metadata::text AS m FROM audit_logs WHERE resource_type='action_item' AND resource_id=$1",
            first.id,
        )
        assert {"action_item.created", "action_item.cancelled"} <= {r["action"] for r in audit}
        # org-wide audit metadata carries no free text
        assert not any(word in r["m"] for r in audit for word in ("Superseded", "Validate", "tickets.test"))

        # --- project and organization isolation ---
        _p2_incident, p2_postmortem = await _new_postmortem(
            app, world, [ActionItem(description="Restricted work")], project="p2", title="p2 outage"
        )
        await app.call("rita", incidents.approve_postmortem, org, p2_postmortem.id)
        secret = p2_postmortem.action_items[0].id

        for outsider in ("eve", "nobody", "bob"):
            for function, extra in (
                (ledger.get_item, ()),
                (ledger.get_history, ()),
                (ledger.update_item, (ActionItemPatch(expected_version=1, status="done"),)),
            ):
                with pytest.raises(NotFoundError):
                    await app.call(outsider, function, secret, *extra)
        with pytest.raises(NotFoundError):
            await app.call("eve", ledger.add_item, p2_postmortem.id, ActionItemCreate(description="x"))
        with pytest.raises(NotFoundError):
            await app.call("bob", ledger.add_item, postmortem.id, ActionItemCreate(description="x"))
        with pytest.raises(PermissionDeniedError):
            await app.call("eve", incidents.get_postmortem, org, p2_postmortem.id)
        eve_incidents = await app.call("eve", incidents.list_incidents, org, IncidentFilter(limit=200))
        assert eve_incidents and world.project["p2"] not in {i.project_id for i in eve_incidents}

        async def listed(who, **filters):
            return (await app.call(who, ledger.list_items, ActionItemFilter(limit=100, **filters))).items

        assert secret in {i.id for i in await listed("alice")}
        eve_items = await listed("eve")
        assert eve_items and {i.project_id for i in eve_items} == {world.project["p1"]}
        assert await listed("eve", project_id=world.project["p2"]) == []
        assert await listed("eve", postmortem_id=p2_postmortem.id) == []
        assert await listed("nobody") == []
        assert {i.organization_id for i in await listed("bob")} == {world.org["b"]}
        assert await listed("bob", postmortem_id=postmortem.id) == []

        overdue = await listed("alice", overdue=True)
        assert [i.id for i in overdue] == [first.id] and overdue[0].is_overdue
        assert {i.id for i in await listed("vic", owner="me")} == {first.id}
        # drafts never appear in the ledger list
        assert world.legacy["draft"] not in {i.postmortem_id for i in await listed("alice")}
        by_incident = await listed("alice", incident_id=incident.id)
        assert {i.incident_id for i in by_incident} == {incident.id}
        can = await app.call("alice", ledger.list_items, ActionItemFilter(postmortem_id=postmortem.id))
        cannot = await app.call("vic", ledger.list_items, ActionItemFilter(postmortem_id=postmortem.id))
        assert can.can_create and not cannot.can_create

        # pagination is exact under project scoping
        pages = [
            item.id
            for offset in range(0, len(eve_items) + 2, 2)
            for item in (await app.call("eve", ledger.list_items, ActionItemFilter(limit=2, offset=offset))).items
        ]
        assert pages == [i.id for i in eve_items]
        world.items.update(first=first.id, added=added.id, secret=secret)

    run_with_app(env, scenario)


def test_concurrent_updates_cannot_overwrite_each_other(env, ledger_on) -> None:
    async def scenario(app, world, database):
        _incident, postmortem = await _new_postmortem(
            app, world, [ActionItem(description="one"), ActionItem(description="two")], title="race"
        )
        await app.call("rita", incidents.approve_postmortem, world.org["a"], postmortem.id)
        one, two = (item.id for item in postmortem.action_items)

        results = await asyncio.gather(
            *(
                app.call("alice", ledger.update_item, one,
                         ActionItemPatch(expected_version=1, description=f"writer {n}"))
                for n in range(6)
            ),
            return_exceptions=True,
        )
        won = [r for r in results if not isinstance(r, BaseException)]
        lost = [r for r in results if isinstance(r, ConflictError)]
        assert (len(won), len(lost)) == (1, 5), results

        # two different items of one postmortem: both writes survive in the mirror
        current = await app.call("alice", ledger.get_item, one)
        await asyncio.gather(
            app.call("alice", ledger.update_item, one,
                     ActionItemPatch(expected_version=current.version, status="in_progress")),
            app.call("alice", ledger.update_item, two, ActionItemPatch(expected_version=1, status="done")),
        )
        mirror = json.loads(
            (await _fetch(database, "SELECT action_items::text FROM postmortems WHERE id=$1", postmortem.id))[0][0]
        )
        assert sorted(m["status"] for m in mirror) == ["done", "in_progress"]

    run_with_app(env, scenario)


def test_ledger_switched_off_keeps_previous_behaviour(env, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "action_ledger_enabled", False)

    async def scenario(app, world, database):
        listing = await app.call("alice", ledger.list_items, ActionItemFilter())
        assert listing.enabled is False and listing.items == []
        with pytest.raises(ConflictError) as disabled:
            await app.call("alice", ledger.update_item, world.items["first"],
                           ActionItemPatch(expected_version=1, status="done"))
        assert disabled.value.error_code == "action_ledger.disabled"
        # drafts still work, and rows are kept in step for a later switch-on
        _incident, postmortem = await _new_postmortem(
            app, world, [ActionItem(description="while off")], title="flag off"
        )
        await app.call("rita", incidents.approve_postmortem, world.org["a"], postmortem.id)
        shown = await app.call("vic", incidents.get_postmortem, world.org["a"], postmortem.id)
        assert [i.description for i in shown.action_items] == ["while off"]
        assert (await _fetch(
            database, "SELECT count(*) FROM action_items WHERE postmortem_id=$1", postmortem.id
        ))[0][0] == 1

    run_with_app(env, scenario)


def test_adding_to_a_postmortem_that_was_never_backfilled_keeps_its_items(env, ledger_on) -> None:
    async def scenario(app, world, database):
        pm = world.legacy["approved"]
        await _exec(database, "DELETE FROM action_items WHERE postmortem_id=$1", pm)
        shown = await app.call("vic", incidents.get_postmortem, world.org["a"], pm)
        assert len(shown.action_items) == 3 and shown.action_items[0].id is None  # JSON fallback
        await app.call("alice", ledger.add_item, pm, ActionItemCreate(description="fourth"))
        after = await app.call("vic", incidents.get_postmortem, world.org["a"], pm)
        assert len(after.action_items) == 4 and all(i.id for i in after.action_items)

    run_with_app(env, scenario)


def test_backfill_reports_and_repairs_a_stale_mirror(env, ledger_on) -> None:
    async def scenario(app, world, database):
        pm = world.legacy["dup1"]
        # what an older application version would leave behind after editing a draft
        await _exec(
            database,
            "UPDATE postmortems SET action_items=$2::jsonb WHERE id=$1",
            pm,
            json.dumps([{"description": "rewritten by old code", "owner": None, "status": "open"}]),
        )
        report = await _run_backfill(app, world, apply=False, resync_mismatched=True)
        assert pm in report.mismatched and report.resynced == 0
        repaired = await _run_backfill(app, world, apply=True, resync_mismatched=True)
        assert pm in repaired.mismatched and repaired.resynced >= 1
        rows = await _fetch(database, "SELECT description FROM action_items WHERE postmortem_id=$1", pm)
        assert [r[0] for r in rows] == ["rewritten by old code"]

    run_with_app(env, scenario)


# --- reminders -------------------------------------------------------------------


class _Outbox:
    def __init__(self) -> None:
        self.messages = []
        self.failing = False

    async def send(self, message) -> None:
        if self.failing:
            raise EmailDeliveryError("provider down")
        self.messages.append(message)


def test_reminders_are_scoped_idempotent_and_retry_safe(env, ledger_on) -> None:
    async def scenario(app, world, database):
        org = world.org["a"]
        await _exec(database, "UPDATE action_items SET owner_user_id=NULL")
        incident, postmortem = await _new_postmortem(
            app, world,
            [ActionItem(description=name) for name in
             ("overdue item", "soon item", "later item", "done item", "cancelled item",
              "no access item", "gone owner item")],
            title="reminders",
        )
        await app.call("rita", incidents.approve_postmortem, org, postmortem.id)
        ids = {item.description: item.id for item in postmortem.action_items}

        async def set_item(name, owner, days, status="open"):
            await _exec(
                database,
                "UPDATE action_items SET owner_user_id=$2, due_date=$3, status=$4, "
                "cancelled_reason=CASE WHEN $4='cancelled' THEN 'r' END WHERE id=$1",
                ids[name], world.user[owner], TODAY + timedelta(days=days), status,
            )

        await set_item("overdue item", "olive", -2)
        await set_item("soon item", "olive", 2)
        await set_item("later item", "olive", 30)
        await set_item("done item", "olive", -2, "done")
        await set_item("cancelled item", "olive", -2, "cancelled")
        await set_item("no access item", "nobody", -2)
        await set_item("gone owner item", "dee", -2)
        # org B has its own overdue item, which org A's run must never touch
        await _exec(database, "UPDATE action_items SET owner_user_id=$2, due_date=$3 WHERE postmortem_id=$1",
                    world.legacy["orgb"], world.user["bob"], TODAY - timedelta(days=1))
        before = await _fetch(database, "SELECT updated_at, version FROM action_items WHERE id=$1", ids["overdue item"])

        outbox = _Outbox()
        outbox.failing = True
        failed = await reminders.run_reminders(app.scope, org, sender=outbox, today=TODAY)
        assert (failed.emails_sent, failed.emails_failed) == (0, 1)
        assert (await _fetch(database, "SELECT count(*) FROM action_items WHERE "
                "reminder_overdue_for IS NOT NULL OR reminder_due_soon_for IS NOT NULL"))[0][0] == 0

        outbox.failing = False
        # two overlapping runs: the claim lets exactly one of them send
        runs = await asyncio.gather(
            *(reminders.run_reminders(app.scope, org, sender=outbox, today=TODAY) for _ in range(2))
        )
        assert sum(r.emails_sent for r in runs) == 1 and len(outbox.messages) == 1
        assert runs[0].items_without_eligible_owner == 2
        message = outbox.messages[0]
        assert message.to == "olive@example.test"
        for expected in ("overdue item", "soon item", f"/incidents/{incident.id}?tab=postmortem"):
            assert expected in message.text
        for excluded in ("later item", "done item", "cancelled item", "no access item",
                         "gone owner item", "B only"):
            assert excluded not in message.text and excluded not in message.html
        after = await _fetch(database, "SELECT updated_at, version FROM action_items WHERE id=$1", ids["overdue item"])
        assert tuple(after[0].values()) == tuple(before[0].values())  # a reminder is not an edit

        again = await reminders.run_reminders(app.scope, org, sender=outbox, today=TODAY)
        assert again.emails_sent == 0 and len(outbox.messages) == 1

        # once the "soon" item passes its date it gets exactly one overdue reminder
        later = TODAY + timedelta(days=3)
        await reminders.run_reminders(app.scope, org, sender=outbox, today=later)
        await reminders.run_reminders(app.scope, org, sender=outbox, today=later)
        assert len(outbox.messages) == 2 and "soon item" in outbox.messages[1].text
        assert "overdue item" not in outbox.messages[1].text
        # moving a due date re-arms the reminder
        await set_item("overdue item", "olive", -1)
        await reminders.run_reminders(app.scope, org, sender=outbox, today=TODAY)
        assert len(outbox.messages) == 3 and "overdue item" in outbox.messages[2].text

        history = await app.call("vic", ledger.get_history, ids["soon item"])
        assert [e.changes["reminder"]["to"] for e in reversed(history) if e.event_type == "reminder_sent"] == [
            "due_soon", "overdue",
        ]
        assert (await _fetch(database, "SELECT count(*) FROM action_items WHERE organization_id=$1 AND "
                "reminder_overdue_for IS NOT NULL", world.org["b"]))[0][0] == 0

        # a history write failing after delivery neither duplicates nor strands anyone
        other_owner = ids["later item"]
        await set_item("overdue item", "olive", -3)
        await _exec(database, "UPDATE action_items SET owner_user_id=$2, due_date=$3 WHERE id=$1",
                    other_owner, world.user["vic"], TODAY - timedelta(days=3))
        original = ledger.record_change

        async def broken(*args, **kwargs):
            raise RuntimeError("history unavailable")

        mp = pytest.MonkeyPatch()
        mp.setattr(ledger, "record_change", broken)
        try:
            both = _Outbox()
            outcome = await reminders.run_reminders(app.scope, org, sender=both, today=TODAY)
        finally:
            mp.setattr(ledger, "record_change", original)
            mp.undo()
        assert outcome.emails_sent == 2
        assert sorted(m.to for m in both.messages) == ["olive@example.test", "vic@example.test"]
        assert (await reminders.run_reminders(app.scope, org, sender=both, today=TODAY)).emails_sent == 0

        other = _Outbox()
        theirs = await reminders.run_reminders(app.scope, world.org["b"], sender=other, today=TODAY)
        assert theirs.emails_sent == 1 and other.messages[0].to == "bob@example.test"
        assert "overdue item" not in other.messages[0].text

        # a suspended organization is neither processed nor emailed
        await set_item("later item", "olive", -1)
        await _exec(database, "UPDATE organizations SET status='suspended' WHERE id=$1", org)
        try:
            silent = _Outbox()
            with pytest.raises(OrganizationSuspendedError):
                await reminders.run_reminders(app.scope, org, sender=silent, today=TODAY)
            assert silent.messages == []
        finally:
            await _exec(database, "UPDATE organizations SET status='active' WHERE id=$1", org)

    run_with_app(env, scenario)


def test_user_data_deletion_unassigns_unfinished_items_only(env, ledger_on) -> None:
    async def scenario(app, world, database):
        org = world.org["a"]
        _incident, postmortem = await _new_postmortem(
            app, world, [ActionItem(description="open work"), ActionItem(description="finished work")],
            title="privacy",
        )
        _incident2, draft = await _new_postmortem(
            app, world, [ActionItem(description="draft work")], title="privacy draft"
        )
        await app.call(
            "alice", incidents.update_postmortem, org, draft.id,
            PostmortemUpdate(action_items=[{
                "id": str(draft.action_items[0].id), "description": "draft work",
                "owner_user_id": str(world.user["olive"]),
            }]),
        )
        await app.call("rita", incidents.approve_postmortem, org, postmortem.id)
        open_id, done_id = (i.id for i in postmortem.action_items)
        await _exec(database, "UPDATE action_items SET owner_user_id=$2 WHERE id = ANY($1::uuid[])",
                    [open_id, done_id], world.user["olive"])
        await _exec(database, "UPDATE action_items SET status='done' WHERE id=$1", done_id)

        result = await app.call("admin", privacy.execute_user_data_deletion, world.user["olive"])
        assert result.status == "completed", result.failed_steps

        owners = {
            r[0]: r[1]
            for r in await _fetch(
                database, "SELECT id, owner_user_id FROM action_items WHERE id = ANY($1::uuid[])",
                [open_id, done_id, draft.action_items[0].id],
            )
        }
        assert owners[open_id] is None and owners[draft.action_items[0].id] is None
        assert owners[done_id] == world.user["olive"]  # history keeps the anonymized reference
        # approving the draft afterwards must not hand the item back
        await app.call("rita", incidents.approve_postmortem, org, draft.id)
        assert (await _fetch(database, "SELECT owner_user_id FROM action_items WHERE id=$1",
                             draft.action_items[0].id))[0][0] is None

    run_with_app(env, scenario)


# --- rollback --------------------------------------------------------------------


def test_downgrade_removes_only_this_feature_and_a_reupgrade_is_clean(env) -> None:
    database, _world, _ = env

    async def counts():
        incident_rows = await _fetch(database, "SELECT count(*) FROM incidents")
        postmortem_rows = await _fetch(database, "SELECT count(*) FROM postmortems")
        return incident_rows[0][0], postmortem_rows[0][0]

    before = asyncio.run(counts())
    down = _alembic(database, "downgrade", _PREVIOUS)
    assert down.returncode == 0, down.stderr[-3000:]

    async def after_down():
        assert not await _fetch(
            database, "SELECT 1 FROM pg_class WHERE relname IN ('action_items','action_item_events')"
        )
        assert not await _fetch(
            database,
            "SELECT 1 FROM pg_constraint WHERE conname IN "
            "('uq_incidents_id_org_project','uq_postmortems_id_org_incident')",
        )
        assert await counts() == before  # the JSON mirror and every record survive

    asyncio.run(after_down())
    up = _alembic(database, "upgrade", _REVISION)
    assert up.returncode == 0, up.stderr[-3000:]
    # `alembic check` compares the models with the newest schema, so apply later revisions too
    head = _alembic(database, "upgrade", "head")
    assert head.returncode == 0, head.stderr[-3000:]
    check = _alembic(database, "check")
    assert check.returncode == 0, check.stdout[-3000:] + check.stderr[-2000:]
