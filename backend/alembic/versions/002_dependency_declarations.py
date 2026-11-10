"""002_dependency_declarations

Revision ID: 002_dependency_declarations
Revises: 001_initial_schema
Create Date: 2026-11-05 11:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '002_dependency_declarations'
down_revision: Union[str, None] = '001_initial_schema'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'dependency_declarations',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('source_version_id', sa.Uuid(), nullable=False),
        sa.Column('target_package_id', sa.Uuid(), nullable=False),
        sa.Column('version_constraint', sa.String(length=255), nullable=True),
        sa.Column('dependency_type', sa.String(length=50), nullable=False, server_default='requires_dist'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ['source_version_id'],
            ['package_versions.id'],
            name=op.f('fk_dependency_declarations_source_version_id_package_versions'),
            ondelete='CASCADE'
        ),
        sa.ForeignKeyConstraint(
            ['target_package_id'],
            ['packages.id'],
            name=op.f('fk_dependency_declarations_target_package_id_packages'),
            ondelete='CASCADE'
        ),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_dependency_declarations')),
        sa.UniqueConstraint(
            'source_version_id',
            'target_package_id',
            'dependency_type',
            name='uq_dep_declarations_source_target_type'
        )
    )
    op.create_index(
        'ix_dep_declarations_source_target',
        'dependency_declarations',
        ['source_version_id', 'target_package_id'],
        unique=False
    )
    op.create_index(
        'ix_dep_declarations_target_package_id',
        'dependency_declarations',
        ['target_package_id'],
        unique=False
    )


def downgrade() -> None:
    op.drop_index('ix_dep_declarations_target_package_id', table_name='dependency_declarations')
    op.drop_index('ix_dep_declarations_source_target', table_name='dependency_declarations')
    op.drop_table('dependency_declarations')
