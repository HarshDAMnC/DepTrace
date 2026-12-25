"""004_version_aware_rbac_audit

Revision ID: 004_version_aware_rbac_audit
Revises: 003_auth_projects_vulns
Create Date: 2026-12-07 12:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "004_version_aware_rbac_audit"
down_revision: Union[str, None] = "003_auth_projects_vulns"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. DependencyDeclaration version-aware columns
    with op.batch_alter_table("dependency_declarations") as batch_op:
        batch_op.drop_constraint("uq_dep_declarations_source_target_type", type_="unique")
        batch_op.add_column(sa.Column("target_version_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("environment_marker", sa.String(length=255), nullable=True))
        batch_op.add_column(
            sa.Column(
                "resolution_status",
                sa.String(length=32),
                nullable=False,
                server_default="constraint_only",
            )
        )
        batch_op.add_column(sa.Column("resolution_source", sa.String(length=32), nullable=True))
        batch_op.create_foreign_key(
            "fk_dependency_declarations_target_version_id_package_versions",
            "package_versions",
            ["target_version_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index(
            "ix_dep_declarations_target_version_id", ["target_version_id"], unique=False
        )

    # 2. Project & ProjectDependency enhancements
    with op.batch_alter_table("projects") as batch_op:
        batch_op.add_column(
            sa.Column(
                "health_model_version",
                sa.String(length=32),
                nullable=False,
                server_default="2.0.0",
            )
        )
        batch_op.add_column(
            sa.Column("coverage_percent", sa.Float(), nullable=False, server_default="100.0")
        )
        batch_op.add_column(
            sa.Column(
                "analysis_status",
                sa.String(length=32),
                nullable=False,
                server_default="complete",
            )
        )
        batch_op.add_column(
            sa.Column("resolved_dependencies_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("inferred_dependencies_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("unresolved_dependencies_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(sa.Column("graph_snapshot", sa.JSON(), nullable=True))

    with op.batch_alter_table("project_dependencies") as batch_op:
        batch_op.add_column(sa.Column("resolved_version_id", sa.Uuid(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "resolution_status",
                sa.String(length=32),
                nullable=False,
                server_default="unresolved",
            )
        )
        batch_op.add_column(sa.Column("resolution_source", sa.String(length=32), nullable=True))
        batch_op.add_column(
            sa.Column(
                "dependency_type",
                sa.String(length=32),
                nullable=False,
                server_default="runtime",
            )
        )
        batch_op.add_column(sa.Column("environment_marker", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("latest_available_version", sa.String(length=100), nullable=True))
        batch_op.add_column(
            sa.Column("is_outdated", sa.Boolean(), nullable=False, server_default="false")
        )
        batch_op.add_column(sa.Column("parent_package_key", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("dependency_path", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("vulnerabilities_json", sa.JSON(), nullable=True))
        batch_op.create_foreign_key(
            "fk_project_dependencies_resolved_version_id_package_versions",
            "package_versions",
            ["resolved_version_id"],
            ["id"],
            ondelete="SET NULL",
        )

    # 3. IngestionJob async durable queue columns
    with op.batch_alter_table("ingestion_jobs") as batch_op:
        batch_op.add_column(
            sa.Column("ecosystem", sa.String(length=32), nullable=False, server_default="pypi")
        )
        batch_op.add_column(sa.Column("package_name", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("idempotency_key", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("requested_by_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_foreign_key(
            "fk_ingestion_jobs_requested_by_id_users",
            "users",
            ["requested_by_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_ingestion_jobs_package_name", ["package_name"], unique=False)
        batch_op.create_index("ix_ingestion_jobs_idempotency_key", ["idempotency_key"], unique=False)
        batch_op.create_index("ix_ingestion_jobs_next_run_at", ["next_run_at"], unique=False)
        batch_op.create_index(
            "ix_ingestion_jobs_status_next_run", ["status", "next_run_at"], unique=False
        )

    # 4. User auth provider columns
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("auth_provider", sa.String(length=32), nullable=False, server_default="local")
        )
        batch_op.add_column(sa.Column("google_sub", sa.String(length=128), nullable=True))
        batch_op.create_unique_constraint("uq_users_google_sub", ["google_sub"])

    # 5. Governance tables: graph_revisions, roles, permissions, role_permissions, refresh_tokens, audit_logs
    op.create_table(
        "graph_revisions",
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("ecosystem", name=op.f("pk_graph_revisions")),
    )

    op.create_table(
        "roles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=32), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.Column("hierarchy_level", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_roles")),
        sa.UniqueConstraint("name", name=op.f("uq_roles_name")),
    )
    op.create_index(op.f("ix_roles_name"), "roles", ["name"], unique=True)

    op.create_table(
        "permissions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_permissions")),
        sa.UniqueConstraint("code", name=op.f("uq_permissions_code")),
    )
    op.create_index(op.f("ix_permissions_code"), "permissions", ["code"], unique=True)

    op.create_table(
        "role_permissions",
        sa.Column("role_id", sa.Uuid(), nullable=False),
        sa.Column("permission_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["permission_id"], ["permissions.id"],
            name=op.f("fk_role_permissions_permission_id_permissions"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["role_id"], ["roles.id"],
            name=op.f("fk_role_permissions_role_id_roles"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("role_id", "permission_id", name=op.f("pk_role_permissions")),
    )

    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("jti", sa.String(length=64), nullable=False),
        sa.Column("family_id", sa.String(length=64), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("replaced_by_jti", sa.String(length=64), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"],
            name=op.f("fk_refresh_tokens_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_refresh_tokens")),
        sa.UniqueConstraint("jti", name=op.f("uq_refresh_tokens_jti")),
    )
    op.create_index(op.f("ix_refresh_tokens_family_id"), "refresh_tokens", ["family_id"], unique=False)
    op.create_index(op.f("ix_refresh_tokens_jti"), "refresh_tokens", ["jti"], unique=True)
    op.create_index(op.f("ix_refresh_tokens_user_id"), "refresh_tokens", ["user_id"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("actor_username", sa.String(length=64), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="success"),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"],
            name=op.f("fk_audit_logs_actor_user_id_users"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    op.create_index(op.f("ix_audit_logs_action"), "audit_logs", ["action"], unique=False)
    op.create_index(op.f("ix_audit_logs_actor_user_id"), "audit_logs", ["actor_user_id"], unique=False)
    op.create_index(op.f("ix_audit_logs_created_at"), "audit_logs", ["created_at"], unique=False)
    op.create_index("ix_audit_logs_action_created", "audit_logs", ["action", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_table("audit_logs")
    op.drop_table("refresh_tokens")
    op.drop_table("role_permissions")
    op.drop_table("permissions")
    op.drop_table("roles")
    op.drop_table("graph_revisions")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("uq_users_google_sub", type_="unique")
        batch_op.drop_column("google_sub")
        batch_op.drop_column("auth_provider")

    with op.batch_alter_table("ingestion_jobs") as batch_op:
        batch_op.drop_index("ix_ingestion_jobs_status_next_run")
        batch_op.drop_index("ix_ingestion_jobs_next_run_at")
        batch_op.drop_index("ix_ingestion_jobs_idempotency_key")
        batch_op.drop_index("ix_ingestion_jobs_package_name")
        batch_op.drop_constraint("fk_ingestion_jobs_requested_by_id_users", type_="foreignkey")
        batch_op.drop_column("next_run_at")
        batch_op.drop_column("requested_by_id")
        batch_op.drop_column("idempotency_key")
        batch_op.drop_column("package_name")
        batch_op.drop_column("ecosystem")

    with op.batch_alter_table("project_dependencies") as batch_op:
        batch_op.drop_constraint("fk_project_dependencies_resolved_version_id_package_versions", type_="foreignkey")
        batch_op.drop_column("vulnerabilities_json")
        batch_op.drop_column("dependency_path")
        batch_op.drop_column("parent_package_key")
        batch_op.drop_column("is_outdated")
        batch_op.drop_column("latest_available_version")
        batch_op.drop_column("environment_marker")
        batch_op.drop_column("dependency_type")
        batch_op.drop_column("resolution_source")
        batch_op.drop_column("resolution_status")
        batch_op.drop_column("resolved_version_id")

    with op.batch_alter_table("projects") as batch_op:
        batch_op.drop_column("graph_snapshot")
        batch_op.drop_column("unresolved_dependencies_count")
        batch_op.drop_column("inferred_dependencies_count")
        batch_op.drop_column("resolved_dependencies_count")
        batch_op.drop_column("analysis_status")
        batch_op.drop_column("coverage_percent")
        batch_op.drop_column("health_model_version")

    with op.batch_alter_table("dependency_declarations") as batch_op:
        batch_op.drop_index("ix_dep_declarations_target_version_id")
        batch_op.drop_constraint("fk_dependency_declarations_target_version_id_package_versions", type_="foreignkey")
        batch_op.drop_column("resolution_source")
        batch_op.drop_column("resolution_status")
        batch_op.drop_column("environment_marker")
        batch_op.drop_column("target_version_id")
        batch_op.create_unique_constraint(
            "uq_dep_declarations_source_target_type",
            ["source_version_id", "target_package_id", "dependency_type"],
        )
