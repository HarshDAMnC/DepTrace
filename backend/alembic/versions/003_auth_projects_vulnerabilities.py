"""003_auth_projects_vulns

Revision ID: 003_auth_projects_vulns
Revises: 002_dependency_declarations
Create Date: 2026-11-09 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '003_auth_projects_vulns'
down_revision: Union[str, None] = '002_dependency_declarations'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Users table
    op.create_table(
        'users',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('username', sa.String(length=64), nullable=False),
        sa.Column('hashed_password', sa.String(length=255), nullable=False),
        sa.Column('role', sa.String(length=32), nullable=False, server_default='user'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_users')),
        sa.UniqueConstraint('email', name=op.f('uq_users_email')),
        sa.UniqueConstraint('username', name=op.f('uq_users_username')),
    )
    op.create_index(op.f('ix_users_email'), 'users', ['email'], unique=True)
    op.create_index(op.f('ix_users_username'), 'users', ['username'], unique=True)

    # 2. Projects table
    op.create_table(
        'projects',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('owner_id', sa.Uuid(), nullable=True),
        sa.Column('ecosystem', sa.String(length=32), nullable=False, server_default='pypi'),
        sa.Column('status', sa.String(length=32), nullable=False, server_default='analyzed'),
        sa.Column('manifest_filename', sa.String(length=255), nullable=False, server_default='requirements.txt'),
        sa.Column('manifest_content', sa.Text(), nullable=True),
        sa.Column('total_dependencies', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('direct_dependencies', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('transitive_dependencies', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('broken_dependencies_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('vulnerabilities_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('max_blast_radius_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('health_score', sa.Float(), nullable=False, server_default='100.0'),
        sa.Column('analysis_summary', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['owner_id'], ['users.id'], name=op.f('fk_projects_owner_id_users'), ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_projects')),
    )
    op.create_index(op.f('ix_projects_owner_id'), 'projects', ['owner_id'], unique=False)

    # 3. Project Dependencies table
    op.create_table(
        'project_dependencies',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('project_id', sa.Uuid(), nullable=False),
        sa.Column('package_name', sa.String(length=255), nullable=False),
        sa.Column('version_specifier', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('resolved_version', sa.String(length=100), nullable=True),
        sa.Column('is_direct', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('is_broken', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('broken_reason', sa.Text(), nullable=True),
        sa.Column('vulnerabilities_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('blast_radius_score', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('impacted_nodes_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('dependency_depth', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_project_dependencies_project_id_projects'), ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_project_dependencies')),
    )
    op.create_index(op.f('ix_project_dependencies_project_id'), 'project_dependencies', ['project_id'], unique=False)
    op.create_index(op.f('ix_project_dependencies_package_name'), 'project_dependencies', ['package_name'], unique=False)
    op.create_index('ix_project_deps_project_package', 'project_dependencies', ['project_id', 'package_name'], unique=False)

    # 4. Vulnerabilities table
    op.create_table(
        'vulnerabilities',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('vuln_id', sa.String(length=64), nullable=False),
        sa.Column('package_name', sa.String(length=255), nullable=False),
        sa.Column('ecosystem', sa.String(length=32), nullable=False, server_default='PyPI'),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('details', sa.Text(), nullable=True),
        sa.Column('severity', sa.String(length=32), nullable=False, server_default='MEDIUM'),
        sa.Column('cvss_score', sa.Float(), nullable=True),
        sa.Column('affected_versions', sa.JSON(), nullable=True),
        sa.Column('fixed_versions', sa.JSON(), nullable=True),
        sa.Column('references_json', sa.JSON(), nullable=True),
        sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_vulnerabilities')),
        sa.UniqueConstraint('vuln_id', name=op.f('uq_vulnerabilities_vuln_id')),
    )
    op.create_index(op.f('ix_vulnerabilities_vuln_id'), 'vulnerabilities', ['vuln_id'], unique=True)
    op.create_index(op.f('ix_vulnerabilities_package_name'), 'vulnerabilities', ['package_name'], unique=False)
    op.create_index(op.f('ix_vulnerabilities_ecosystem'), 'vulnerabilities', ['ecosystem'], unique=False)
    op.create_index('ix_vulns_pkg_ecosystem', 'vulnerabilities', ['package_name', 'ecosystem'], unique=False)


def downgrade() -> None:
    op.drop_table('vulnerabilities')
    op.drop_table('project_dependencies')
    op.drop_table('projects')
    op.drop_table('users')
