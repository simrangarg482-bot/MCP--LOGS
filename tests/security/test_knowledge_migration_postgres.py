"""Migration `c8e2f4a6b1d3` (`knowledge:read`) on real Postgres: who receives the
permission, who must not, that row-level security is restored, and that it works
for a migration role that cannot bypass row-level security.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import uuid

import asyncpg
import pytest

from tests.database.test_roles_migration_postgres import (
    _ROOT,
    _alembic,
    _dsn,
    _exec,
    _fetch,
    _parts,
    pytestmark,  # noqa: F401
    _SUPER_URL,
)

_PREVIOUS = "a9d3c6e1f4b7"
_REVISION = "c8e2f4a6b1d3"

_SEED = """
INSERT INTO organizations (name, slug, status) VALUES ('A','a','active'), ('B','b','active');
INSERT INTO roles (organization_id, name)
    SELECT o.id, n FROM organizations o CROSS JOIN (VALUES ('custom'), ('deny-all')) t(n);
INSERT INTO role_permissions
    SELECT r.id, p.id FROM roles r, permissions p WHERE r.name='custom' AND p.code='observability:read';
"""

_GRANTED = """
SELECT r.name, coalesce(o.slug, '-') AS org,
       bool_or(p.code = 'knowledge:read') AS granted, count(p.code) AS permissions
FROM roles r
LEFT JOIN organizations o ON o.id = r.organization_id
LEFT JOIN role_permissions rp ON rp.role_id = r.id
LEFT JOIN permissions p ON p.id = rp.permission_id
GROUP BY r.id, r.name, o.slug
"""

_FORCED = (
    "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
    "WHERE relname IN ('roles','role_permissions') ORDER BY relname"
)


@pytest.fixture()
def database():
    name = f"ekip_know_{uuid.uuid4().hex[:8]}"

    async def run(sql: str) -> None:
        await _exec("postgres", sql)

    asyncio.run(run(f'CREATE DATABASE "{name}"'))
    try:
        result = _alembic(name, "upgrade", _PREVIOUS)
        assert result.returncode == 0, result.stderr[-2000:]
        asyncio.run(_exec(name, _SEED))
        yield name
    finally:
        asyncio.run(run(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


def _rows(database: str) -> dict[tuple[str, str], tuple[bool, int]]:
    return {
        (r["org"], r["name"]): (bool(r["granted"]), r["permissions"])
        for r in asyncio.run(_fetch(database, _GRANTED))
    }


def _assert_granted_correctly(database: str, before: dict) -> None:
    after = _rows(database)
    assert after.keys() == before.keys()
    for key, (_, count) in before.items():
        if count == 0:
            assert after[key] == (False, 0), f"{key} was a deny-all role and must stay empty"
        else:
            assert after[key] == (True, count + 1), f"{key} should gain exactly knowledge:read"
    assert [tuple(r)[1:] for r in asyncio.run(_fetch(database, _FORCED))] == [(True, True)] * 2


def test_every_role_with_permissions_gains_it_and_empty_roles_do_not(database) -> None:
    before = _rows(database)
    assert before[("-", "admin")][1] > 0 and before[("a", "deny-all")] == (False, 0)

    result = _alembic(database, "upgrade", _REVISION)
    assert result.returncode == 0, result.stderr[-2000:]
    _assert_granted_correctly(database, before)

    down = _alembic(database, "downgrade", _PREVIOUS)
    assert down.returncode == 0, down.stderr[-2000:]
    assert _rows(database) == before
    assert not asyncio.run(_fetch(database, "SELECT 1 FROM permissions WHERE code='knowledge:read'"))
    assert [tuple(r)[1:] for r in asyncio.run(_fetch(database, _FORCED))] == [(True, True)] * 2

    again = _alembic(database, "upgrade", _REVISION)
    assert again.returncode == 0, again.stderr[-2000:]
    _assert_granted_correctly(database, before)


def test_works_when_the_migration_role_is_an_owner_without_bypassrls(database) -> None:
    """A hosted database's owner role is not necessarily a superuser; forced
    row-level security would then hide every organization's roles from it.
    """
    owner = f"ekip_owner_{uuid.uuid4().hex[:8]}"
    before = _rows(database)
    asyncio.run(
        _exec(
            database,
            f"""
            CREATE ROLE {owner} LOGIN PASSWORD 'local-owner-pw' NOSUPERUSER NOBYPASSRLS;
            GRANT USAGE, CREATE ON SCHEMA public TO {owner};
            ALTER TABLE roles OWNER TO {owner};
            ALTER TABLE role_permissions OWNER TO {owner};
            ALTER TABLE permissions OWNER TO {owner};
            ALTER TABLE alembic_version OWNER TO {owner};
            """,
        )
    )
    try:
        parts = _parts(_SUPER_URL)
        url = (
            f"postgresql+asyncpg://{owner}:local-owner-pw@{parts.hostname}:{parts.port}/{database}"
            "?sslmode=disable"
        )
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", _REVISION],
            cwd=_ROOT,
            env=dict(os.environ, MIGRATION_DATABASE_URL=url, DATABASE_URL=url),
            capture_output=True, text=True, timeout=600,
        )
        assert result.returncode == 0, result.stderr[-2000:]
        _assert_granted_correctly(database, before)

        # and the restored FORCE applies to that owner again
        async def visible_as_owner() -> int:
            conn = await asyncpg.connect(
                _dsn(database).split("//")[0] + f"//{owner}:local-owner-pw@{parts.hostname}:{parts.port}/{database}"
            )
            try:
                return await conn.fetchval("SELECT count(*) FROM roles WHERE organization_id IS NOT NULL")
            finally:
                await conn.close()

        assert asyncio.run(visible_as_owner()) == 0
    finally:
        asyncio.run(
            _exec(database, f"REASSIGN OWNED BY {owner} TO CURRENT_USER; DROP OWNED BY {owner}; DROP ROLE {owner}")
        )
