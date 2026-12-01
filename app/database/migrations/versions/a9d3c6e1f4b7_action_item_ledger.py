"""action_items / action_item_events: the Prevention Ledger

Revision ID: a9d3c6e1f4b7
Revises: d3b7f1a9c5e2
Create Date: 2026-11-28 00:00:00.000000

Additive only. See `app/database/models/prevention_models.py` for the
column-by-column rationale and `docs/operations/action-item-ledger.md` for
rollout and rollback.

NO DATA IS MIGRATED HERE, deliberately. `postmortems` is under FORCE ROW LEVEL
SECURITY: a data migration run by a role without BYPASSRLS would see zero rows
and silently "succeed". `scripts/backfill_action_items.py` copies the legacy
`postmortems.action_items` JSON one organization at a time, under that
organization's tenant context, and reports what it did.

The JSON column is untouched, and the application keeps it up to date as a
mirror of the rows, so the previous application version keeps working.

DOWNGRADE DESTROYS ledger-only data (owners, due dates, ticket links,
cancellations, history). Prefer switching `ACTION_LEDGER_ENABLED` off.
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'a9d3c6e1f4b7'
down_revision: str | None = 'd3b7f1a9c5e2'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Duplicated from `c7d4e8f19a2b` on purpose -- revisions stay independently replayable.
_GUC_NAME = 'app.current_organization_id'
_POLICY_NAME = 'tenant_isolation'
_APP_ROLE = 'ekip_app'


def upgrade() -> None:
    op.create_unique_constraint(
        'uq_incidents_id_org_project', 'incidents', ['id', 'organization_id', 'project_id']
    )
    op.create_unique_constraint(
        'uq_postmortems_id_org_incident', 'postmortems', ['id', 'organization_id', 'incident_id']
    )

    # Table names as literals: `tests/database/test_migration_coverage.py`
    # statically scans for `op.create_table('name')`.
    op.create_table(
        'action_items',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('organization_id', sa.UUID(), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('incident_id', sa.UUID(), nullable=False),
        sa.Column('postmortem_id', sa.UUID(), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('status', sa.Text(), server_default=sa.text("'open'"), nullable=False),
        sa.Column('owner_user_id', sa.UUID(), nullable=True),
        sa.Column('owner_label', sa.Text(), nullable=True),
        sa.Column('due_date', sa.Date(), nullable=True),
        sa.Column('external_ticket_url', sa.Text(), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('cancelled_reason', sa.Text(), nullable=True),
        sa.Column('origin', sa.Text(), nullable=False),
        sa.Column('version', sa.Integer(), server_default=sa.text('1'), nullable=False),
        sa.Column('reminder_due_soon_for', sa.Date(), nullable=True),
        sa.Column('reminder_overdue_for', sa.Date(), nullable=True),
        sa.Column('created_by', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('id', 'organization_id', name='uq_action_items_id_organization'),
        sa.UniqueConstraint(
            'postmortem_id', 'position', name='uq_action_items_postmortem_position',
            deferrable=True, initially='DEFERRED',
        ),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(
            ['incident_id', 'organization_id', 'project_id'],
            ['incidents.id', 'incidents.organization_id', 'incidents.project_id'],
            name='fk_action_items_incident_same_scope', ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['postmortem_id', 'organization_id', 'incident_id'],
            ['postmortems.id', 'postmortems.organization_id', 'postmortems.incident_id'],
            name='fk_action_items_postmortem_same_incident', ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(['owner_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'done', 'cancelled')", name='ck_action_items_status'
        ),
        sa.CheckConstraint('char_length(btrim(description)) >= 1', name='ck_action_items_description'),
        sa.CheckConstraint(
            "status <> 'cancelled' OR char_length(btrim(coalesce(cancelled_reason, ''))) >= 1",
            name='ck_action_items_cancel_reason',
        ),
        sa.CheckConstraint(
            "origin IN ('postmortem_agent', 'manual', 'backfill')", name='ck_action_items_origin'
        ),
    )
    op.create_index(
        'ix_action_items_org_project_status_due', 'action_items',
        ['organization_id', 'project_id', 'status', 'due_date'],
    )
    op.create_index(
        'ix_action_items_org_owner_status', 'action_items',
        ['organization_id', 'owner_user_id', 'status'],
    )
    op.create_index('ix_action_items_incident_id', 'action_items', ['incident_id'])
    op.create_index('ix_action_items_postmortem_id', 'action_items', ['postmortem_id'])
    op.create_index(
        'ix_action_items_org_due_unfinished', 'action_items', ['organization_id', 'due_date'],
        postgresql_where=sa.text("status IN ('open', 'in_progress') AND due_date IS NOT NULL"),
    )

    op.create_table(
        'action_item_events',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('organization_id', sa.UUID(), nullable=False),
        sa.Column('action_item_id', sa.UUID(), nullable=False),
        sa.Column('event_type', sa.Text(), nullable=False),
        sa.Column('actor', sa.Text(), nullable=False),
        sa.Column('changes', sa.dialects.postgresql.JSONB(), nullable=False),
        sa.Column(
            'occurred_at', sa.DateTime(timezone=True),
            server_default=sa.text('clock_timestamp()'), nullable=False,
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(
            ['action_item_id', 'organization_id'],
            ['action_items.id', 'action_items.organization_id'],
            name='fk_action_item_events_item_same_organization', ondelete='CASCADE',
        ),
    )
    op.create_index(
        'ix_action_item_events_item_occurred', 'action_item_events', ['action_item_id', 'occurred_at']
    )
    op.create_index(
        'ix_action_item_events_organization_id', 'action_item_events', ['organization_id']
    )

    for table in ('action_items', 'action_item_events'):
        op.execute(f'ALTER TABLE {table} ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE {table} FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY {_POLICY_NAME} ON {table} '
            f"USING (organization_id = current_setting('{_GUC_NAME}', true)::uuid)"
        )

    # Explicit grants (not relying on default privileges, which only cover tables created by the
    # role that configured them), then history made append-only for the application role. The
    # ON DELETE CASCADE from `action_items` runs with the table owner's rights, so deleting a
    # draft item still removes its history.
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{_APP_ROLE}') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON action_items TO {_APP_ROLE};
                GRANT SELECT, INSERT ON action_item_events TO {_APP_ROLE};
                REVOKE UPDATE, DELETE ON action_item_events FROM {_APP_ROLE};
            END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    for table in ('action_item_events', 'action_items'):
        op.execute(f'DROP POLICY IF EXISTS {_POLICY_NAME} ON {table}')
        op.execute(f'ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE {table} DISABLE ROW LEVEL SECURITY')
    op.drop_table('action_item_events')
    op.drop_table('action_items')
    op.drop_constraint('uq_postmortems_id_org_incident', 'postmortems', type_='unique')
    op.drop_constraint('uq_incidents_id_org_project', 'incidents', type_='unique')
