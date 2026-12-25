"""Central granular permission registry and DB-backed RBAC seeding/lookup."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.governance import Permission, Role, RolePermission

ROLE_HIERARCHY: dict[str, int] = {
    "user": 1,
    "analyst": 2,
    "admin": 3,
    "super_admin": 4,
}

PERMISSION_DESCRIPTIONS: dict[str, str] = {
    "project:create": "Create and upload dependency manifests",
    "project:read_own": "View own projects and dependency reports",
    "project:update_own": "Update or re-run analysis on own projects",
    "project:delete_own": "Delete own projects",
    "analysis:run": "Execute project dependency and health analysis",
    "graph:read": "Read dependency graphs and subgraphs",
    "graph:blast_radius": "Run downstream blast-radius simulations",
    "graph:compare_traversal": "Benchmark Python BFS vs PostgreSQL CTE",
    "vulnerability:read": "Query package vulnerabilities from OSV",
    "vulnerability:scan": "Run active vulnerability scans",
    "report:export": "Export project and AI remediation reports",
    "ingestion:read": "View ingestion job queues and statuses",
    "ingestion:manage": "Queue, cancel, and retry package ingestion jobs",
    "user:manage": "List and activate/deactivate user accounts",
    "role:assign": "Assign lower-level roles (user, analyst) with step-up auth",
    "role:assign_admin": "Grant or revoke admin and super_admin roles with step-up auth",
    "audit:read": "View security and administrative audit logs",
    "cache:manage": "Inspect and flush Redis cache entries",
}

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "guest": [
        "graph:read",
        "vulnerability:read",
    ],
    "user": [
        "project:create",
        "project:read_own",
        "project:update_own",
        "project:delete_own",
        "analysis:run",
        "graph:read",
        "vulnerability:read",
    ],
    "analyst": [
        "project:create",
        "project:read_own",
        "project:update_own",
        "project:delete_own",
        "analysis:run",
        "graph:read",
        "graph:blast_radius",
        "graph:compare_traversal",
        "vulnerability:read",
        "vulnerability:scan",
        "report:export",
        "ingestion:read",
    ],
    "admin": [
        "project:create",
        "project:read_own",
        "project:update_own",
        "project:delete_own",
        "analysis:run",
        "graph:read",
        "graph:blast_radius",
        "graph:compare_traversal",
        "vulnerability:read",
        "vulnerability:scan",
        "report:export",
        "ingestion:read",
        "ingestion:manage",
        "user:manage",
        "role:assign",
        "audit:read",
        "cache:manage",
    ],
    "super_admin": [
        "project:create",
        "project:read_own",
        "project:update_own",
        "project:delete_own",
        "analysis:run",
        "graph:read",
        "graph:blast_radius",
        "graph:compare_traversal",
        "vulnerability:read",
        "vulnerability:scan",
        "report:export",
        "ingestion:read",
        "ingestion:manage",
        "user:manage",
        "role:assign",
        "role:assign_admin",
        "audit:read",
        "cache:manage",
    ],
}


def get_permissions_for_role(role: str) -> list[str]:
    """Return canonical permission codes for a role."""
    return list(ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["guest"]))


async def ensure_rbac_seeded(db: AsyncSession) -> None:
    """Idempotently seed DB-backed roles, permissions, and role_permissions."""
    existing_roles = {
        r.name: r for r in (await db.execute(select(Role))).scalars().all()
    }
    existing_perms = {
        p.code: p for p in (await db.execute(select(Permission))).scalars().all()
    }

    for code, desc in PERMISSION_DESCRIPTIONS.items():
        if code not in existing_perms:
            perm = Permission(code=code, description=desc)
            db.add(perm)
            existing_perms[code] = perm
    await db.flush()

    for role_name, level in ROLE_HIERARCHY.items():
        role = existing_roles.get(role_name)
        if not role:
            role = Role(
                name=role_name,
                description=f"DepTrace {role_name} role",
                hierarchy_level=level,
            )
            db.add(role)
            await db.flush()
            existing_roles[role_name] = role

        current_perm_ids = set(
            (
                await db.execute(
                    select(RolePermission.permission_id).where(
                        RolePermission.role_id == role.id
                    )
                )
            )
            .scalars()
            .all()
        )
        for code in ROLE_PERMISSIONS.get(role_name, []):
            perm = existing_perms.get(code)
            if perm and perm.id not in current_perm_ids:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))
                current_perm_ids.add(perm.id)

    await db.flush()


async def get_db_permissions_for_role(db: AsyncSession, role_name: str) -> list[str]:
    """Read permissions for a role from PostgreSQL/SQLite, seeding defaults if empty."""
    role = (
        await db.execute(select(Role).where(Role.name == role_name))
    ).scalar_one_or_none()
    if role is None:
        await ensure_rbac_seeded(db)
        role = (
            await db.execute(select(Role).where(Role.name == role_name))
        ).scalar_one_or_none()

    if role is None:
        return get_permissions_for_role(role_name)

    codes = (
        (
            await db.execute(
                select(Permission.code)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role.id)
            )
        )
        .scalars()
        .all()
    )
    return sorted(codes) if codes else get_permissions_for_role(role_name)
