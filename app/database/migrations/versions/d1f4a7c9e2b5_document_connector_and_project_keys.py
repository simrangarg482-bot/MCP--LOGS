"""document connector ownership, sync conflict count, project foreign keys

Revision ID: d1f4a7c9e2b5
Revises: c8e2f4a6b1d3
Create Date: 2026-11-28 00:00:02.000000

Permission-faithful retrieval, phase P4.

* `documents.connector_config_id`: which connector owns a document (nullable:
  manual documents, and legacy rows until reconciled).
* `ingestion_jobs.items_conflicted`: items a connector skipped because another
  connector in a different project owns them.
* An index for the project/permission search predicate.
* Composite foreign keys so that an incident, document or connector can only
  name a project of its own organization. Added `NOT VALID`: they apply to every
  new or changed row immediately but do not scan existing rows. Validate them
  after `scripts/access_preflight.py` reports no foreign-project rows:

      ALTER TABLE incidents VALIDATE CONSTRAINT fk_incidents_project_same_org;
      ALTER TABLE documents VALIDATE CONSTRAINT fk_documents_project_same_org;
      ALTER TABLE connector_configs VALIDATE CONSTRAINT fk_connector_configs_project_same_org;

Additive: the previous application version keeps working. Downgrading loses the
connector attribution.
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = 'd1f4a7c9e2b5'
down_revision: str | None = 'c8e2f4a6b1d3'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PROJECT_KEYS = (
    ('incidents', 'fk_incidents_project_same_org'),
    ('documents', 'fk_documents_project_same_org'),
    ('connector_configs', 'fk_connector_configs_project_same_org'),
)


def upgrade() -> None:
    op.add_column('documents', sa.Column('connector_config_id', sa.UUID(), nullable=True))
    op.create_foreign_key(
        'fk_documents_connector_config', 'documents', 'connector_configs',
        ['connector_config_id'], ['id'], ondelete='SET NULL',
    )
    op.create_index(
        'ix_documents_connector_config', 'documents', ['connector_config_id'],
        postgresql_where=sa.text('connector_config_id IS NOT NULL'),
    )
    op.create_index(
        'ix_documents_org_project_acl', 'documents',
        ['organization_id', 'project_id', 'acl_permission_code'],
    )
    op.add_column(
        'ingestion_jobs',
        sa.Column('items_conflicted', sa.Integer(), server_default=sa.text('0'), nullable=False),
    )
    op.create_unique_constraint('uq_projects_id_organization', 'projects', ['id', 'organization_id'])
    for table, name in _PROJECT_KEYS:
        op.execute(
            f'ALTER TABLE {table} ADD CONSTRAINT {name} '
            'FOREIGN KEY (project_id, organization_id) '
            'REFERENCES projects (id, organization_id) NOT VALID'
        )


def downgrade() -> None:
    for table, name in _PROJECT_KEYS:
        op.execute(f'ALTER TABLE {table} DROP CONSTRAINT {name}')
    op.drop_constraint('uq_projects_id_organization', 'projects', type_='unique')
    op.drop_column('ingestion_jobs', 'items_conflicted')
    op.drop_index('ix_documents_org_project_acl', table_name='documents')
    op.drop_index('ix_documents_connector_config', table_name='documents')
    op.drop_constraint('fk_documents_connector_config', 'documents', type_='foreignkey')
    op.drop_column('documents', 'connector_config_id')
