"""knowledge:read permission, granted to every existing role that grants anything

Revision ID: c8e2f4a6b1d3
Revises: a9d3c6e1f4b7
Create Date: 2026-11-28 00:00:01.000000

Permission-faithful retrieval, phase P3 (docs/permission-faithful-retrieval-plan.md).

Adds the permission code and grants it to every role -- built-in and custom --
that already has at least one permission, so nobody's access changes until an
administrator removes it.

ROLES WITH NO PERMISSIONS ARE LEFT EMPTY, deliberately. As a project membership
an empty role denies everything on that project; granting it anything would
undo that. Anyone whose only roles are empty therefore does not receive the
permission (`scripts/access_preflight.py` lists them).

ROW-LEVEL SECURITY. `roles` and `role_permissions` are under FORCE ROW LEVEL
SECURITY and the built-in `admin` role can be written under no tenant context at
all. This migration therefore lifts FORCE (not row-level security itself) for
the table owner running it, inside this transaction, which holds an exclusive
lock on both tables, and restores it before committing. It then verifies the
result and fails -- rolling everything back -- if any role with permissions
lacks the grant.

Downgrade removes the grants and the code. Turn retrieval enforcement off first:
with enforcement on and no grants, general knowledge is hidden from everyone.
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'c8e2f4a6b1d3'
down_revision: str | None = 'a9d3c6e1f4b7'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen copies (never import application code from a migration).
_CODE = 'knowledge:read'
_DESCRIPTION = 'Search and read ingested knowledge: code, chat, tickets, wiki pages and published documents.'
_RLS_TABLES = ('roles', 'role_permissions')

_MISSING = """
    SELECT count(*) FROM roles r
    WHERE EXISTS (SELECT 1 FROM role_permissions rp WHERE rp.role_id = r.id)
      AND NOT EXISTS (
        SELECT 1 FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
        WHERE rp.role_id = r.id AND p.code = 'knowledge:read')
"""


def _force_rls(enabled: bool) -> None:
    mode = 'FORCE' if enabled else 'NO FORCE'
    for table in _RLS_TABLES:
        op.execute(f'ALTER TABLE {table} {mode} ROW LEVEL SECURITY')


def upgrade() -> None:
    op.execute(
        f"INSERT INTO permissions (code, description) VALUES ('{_CODE}', '{_DESCRIPTION}') "
        'ON CONFLICT (code) DO NOTHING'
    )
    _force_rls(False)
    op.execute(
        f"""
        INSERT INTO role_permissions (role_id, permission_id)
        SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
        WHERE p.code = '{_CODE}'
          AND EXISTS (SELECT 1 FROM role_permissions rp WHERE rp.role_id = r.id)
        ON CONFLICT DO NOTHING
        """
    )
    missing = op.get_bind().execute(sa.text(_MISSING)).scalar()
    if missing:
        raise RuntimeError(f'{missing} role(s) did not receive {_CODE}; nothing was changed.')
    _force_rls(True)


def downgrade() -> None:
    _force_rls(False)
    op.execute(
        'DELETE FROM role_permissions WHERE permission_id IN '
        f"(SELECT id FROM permissions WHERE code = '{_CODE}')"
    )
    op.execute(f"DELETE FROM permissions WHERE code = '{_CODE}'")
    _force_rls(True)
