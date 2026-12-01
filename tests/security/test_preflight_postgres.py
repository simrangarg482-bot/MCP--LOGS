"""The access preflight on REAL Postgres, as `ekip_app`: it finds what it claims
to find, stays inside each organization, and cannot write.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import text

from app.core.access import preflight
from tests.database.test_roles_migration_postgres import _exec, _fetch, pytestmark  # noqa: F401

_TABLES = (
    "incidents", "postmortems", "incident_timeline", "documents", "document_metadata",
    "documentation_chunks", "incidents_chunks", "project_memberships", "user_roles",
    "role_permissions", "connector_configs", "audit_logs",
)


async def _fingerprint(database: str) -> list[str]:
    rows = []
    for table in _TABLES:
        result = await _fetch(
            database, f"SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM {table} t"
        )
        rows.append(result[0][0])
    return rows


async def test_preflight_reports_each_problem_and_changes_nothing(app) -> None:
    world = app.world
    # existing bad data an older version could have written
    # (the foreign key added later refuses new ones, so it is lifted to plant this)
    await _exec(app.database, "ALTER TABLE incidents DROP CONSTRAINT fk_incidents_project_same_org")
    await _exec(
        app.database,
        "INSERT INTO incidents (organization_id, project_id, title, description, status, severity, reported_by) "
        "VALUES ($1,$2,'t','d','open','low',$3)",
        world.org["one"], world.project["c"], world.user["everyone"],
    )
    await _exec(
        app.database,
        "ALTER TABLE incidents ADD CONSTRAINT fk_incidents_project_same_org FOREIGN KEY "
        "(project_id, organization_id) REFERENCES projects (id, organization_id) NOT VALID",
    )
    await _exec(
        app.database,
        "UPDATE documentation_chunks SET content = content || E'\\nAction items:\\n- x' WHERE document_id=$1",
        world.document["runbook-a"],
    )
    before = await _fingerprint(app.database)

    report = await preflight.inspect_organization(app.scope, world.org["one"])

    assert await _fingerprint(app.database) == before
    uid = {name: str(value) for name, value in world.user.items()}
    pid = {name: str(value) for name, value in world.project.items()}
    assert report["memberships_granting_nothing"] == [
        {"user_id": uid["restricted_b"], "project_id": pid["b"]}
    ]
    assert {r["user_id"] for r in report["overrides_removing_incident_access"]} == {
        uid["restricted_b"], uid["restricted_b_partial"],
    }
    assert {r["user_id"] for r in report["members_without_any_incident_access"]} == {
        uid["nobody"], uid["knows_a"],
    }
    assert report["members_whose_roles_grant_nothing"] == []
    assert {r["user_id"] for r in report["project_only_incident_readers"]} == {uid["a_only"], uid["multi"]}
    assert len(report["incidents_in_foreign_projects"]) == 1
    assert [r["document_id"] for r in report["incident_documents_hidden_as_unattributable"]] == [
        str(world.document["orphan"])
    ]
    wrong = {r["document_id"] for r in report["incident_documents_in_the_wrong_project"]}
    assert {str(world.document[k]) for k in ("incident-a", "incident-b", "runbook-a", "runbook-b")} <= wrong
    assert [r["document_id"] for r in report["indexed_action_item_text"]] == [str(world.document["runbook-a"])]
    assert [r["incident_id"] for r in report["timeline_entries_with_other_projects_evidence"]] == [
        str(world.incident["current"])
    ]
    assert {r["source"] for r in report["missing_internal_connectors"]} == {"incidents", "runbooks"}

    # identifiers only: no names, addresses or content
    serialized = json.dumps(report)
    assert "CANARY" not in serialized and "@example.test" not in serialized

    # another organization sees none of it
    other = await preflight.inspect_organization(app.scope, world.org["two"])
    leaked = json.dumps(other)
    assert not any(value in leaked for value in (*uid.values(), *pid.values()) if value != uid["outsider"] and value != pid["c"])


async def test_the_preflight_transaction_cannot_write(app, monkeypatch) -> None:
    monkeypatch.setattr(
        preflight, "CHECKS",
        {"attempted_write": ("x", "UPDATE incidents SET title='changed' WHERE organization_id = :org RETURNING id")},
    )
    before = await _fingerprint(app.database)
    with pytest.raises(Exception, match="read-only transaction"):
        await preflight.inspect_organization(app.scope, app.world.org["one"])
    assert await _fingerprint(app.database) == before
    async with app.scope() as session:  # the connection is usable afterwards
        assert (await session.execute(text("SELECT 1"))).scalar_one() == 1
