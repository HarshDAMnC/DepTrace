"""Idempotent seed script for version-aware DepTrace demonstration data and RBAC roles."""

import asyncio
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.core.rbac import ensure_rbac_seeded
from app.core.security import hash_password
from app.db.database import close_db, get_session_factory, init_db
from app.db.models.package import Package, PackageVersion
from app.repositories.graph_repository import GraphRepository
from app.repositories.package_repository import PackageRepository
from app.repositories.user_repository import UserRepository
from app.services.auth_service import bootstrap_super_admin


async def seed_data() -> None:
    print("[*] Initializing database for seeding...")
    await init_db()
    factory = get_session_factory()

    async with factory() as db:
        print("[*] Seeding RBAC roles and permissions...")
        await ensure_rbac_seeded(db)
        await bootstrap_super_admin(db)

        print("[*] Upserting version-aware packages and releases...")
        repo = PackageRepository(db)

        packages: dict[str, Package] = {}
        versions: dict[str, PackageVersion] = {}

        package_specs = [
            ("web-portal", "pypi", "1.0.0", "Main customer web portal"),
            ("fastapi", "pypi", "0.115.0", "Modern, fast web framework for Python"),
            ("starlette", "pypi", "0.38.0", "The little ASGI framework that shines"),
            ("pydantic", "pypi", "2.9.0", "Data validation using Python type hints"),
            ("anyio", "pypi", "4.4.0", "High level asynchronous concurrency networking framework"),
            ("sniffio", "pypi", "1.3.1", "Sniff out which async library your code is running under"),
            ("idna", "pypi", "3.8", "Internationalized Domain Names in Applications"),
            ("requests", "pypi", "2.32.3", "Python HTTP for Humans"),
            ("urllib3", "pypi", "2.2.2", "HTTP library with thread-safe connection pooling"),
            ("analytics-service", "pypi", "2.0.0", "Batch and real-time analytics microservice"),
            ("data-ingest", "pypi", "1.0.0", "Data pipeline ingestion worker"),
            ("data-transform", "pypi", "1.0.0", "Data normalization and cleaning"),
            ("core-logging", "pypi", "1.2.0", "Structured centralized logging framework"),
            ("base-utils", "pypi", "0.9.0", "Common string and math utility library"),
            ("cycle-auth", "pypi", "1.0.0", "Authentication service (cyclic fixture)"),
            ("cycle-session", "pypi", "1.0.0", "Session storage service (cyclic fixture)"),
            ("cycle-user", "pypi", "1.0.0", "User account profile service (cyclic fixture)"),
            ("critical-crypto", "pypi", "1.0.0", "Cryptographic key derivation and hashing module"),
            ("payment-gateway", "pypi", "1.4.0", "Payment processing integration service"),
        ]

        now = datetime.now(timezone.utc)
        created_pkgs = 0

        for name, eco, ver_str, desc in package_specs:
            pkg, pkg_created = await repo.upsert(
                name=name,
                ecosystem=eco,
                description=desc,
                homepage_url=f"https://github.com/demo/{name}",
                repository_url=f"https://github.com/demo/{name}",
                latest_version=ver_str,
            )
            if pkg_created:
                created_pkgs += 1
            packages[name] = pkg

            ver, _ = await repo.create_version_if_not_exists(
                package_id=pkg.id,
                version=ver_str,
                release_date=now,
                metadata_json={"summary": desc},
            )
            versions[f"{name}@{ver_str}"] = ver

        # Extra historical versions to demonstrate version-aware graph isolation
        historical_versions = [
            ("fastapi", "0.100.0", "Historical FastAPI release"),
            ("starlette", "0.27.0", "Historical Starlette release"),
            ("urllib3", "1.26.4", "Historical urllib3 release"),
        ]
        for name, ver_str, desc in historical_versions:
            pkg = packages[name]
            ver, _ = await repo.create_version_if_not_exists(
                package_id=pkg.id,
                version=ver_str,
                release_date=now,
                metadata_json={"summary": desc},
            )
            versions[f"{name}@{ver_str}"] = ver

        print("[*] Creating version-aware dependency declarations...")
        # (src_key, tgt_pkg_name, tgt_key, constraint)
        dependency_declarations = [
            ("web-portal@1.0.0", "fastapi", "fastapi@0.115.0", ">=0.115.0"),
            ("web-portal@1.0.0", "requests", "requests@2.32.3", ">=2.30.0"),
            ("fastapi@0.115.0", "starlette", "starlette@0.38.0", ">=0.38.0,<0.40.0"),
            ("fastapi@0.115.0", "pydantic", "pydantic@2.9.0", ">=2.0.0,<3.0.0"),
            # Distinct historical version relationship (not merged with 0.115.0)
            ("fastapi@0.100.0", "starlette", "starlette@0.27.0", ">=0.27.0,<0.28.0"),
            ("fastapi@0.100.0", "pydantic", "pydantic@2.9.0", ">=1.7.4,<3.0.0"),
            ("starlette@0.38.0", "anyio", "anyio@4.4.0", ">=4.0.0"),
            ("starlette@0.27.0", "anyio", "anyio@4.4.0", ">=3.4.0"),
            ("anyio@4.4.0", "sniffio", "sniffio@1.3.1", ">=1.1"),
            ("anyio@4.4.0", "idna", "idna@3.8", ">=3.0"),
            ("requests@2.32.3", "urllib3", "urllib3@2.2.2", ">=2.0.0"),
            # Diamond tree
            ("analytics-service@2.0.0", "data-ingest", "data-ingest@1.0.0", ">=1.0.0"),
            ("analytics-service@2.0.0", "data-transform", "data-transform@1.0.0", ">=1.0.0"),
            ("data-ingest@1.0.0", "core-logging", "core-logging@1.2.0", ">=1.0.0"),
            ("data-transform@1.0.0", "core-logging", "core-logging@1.2.0", ">=1.0.0"),
            ("core-logging@1.2.0", "base-utils", "base-utils@0.9.0", ">=0.8.0"),
            # Circular loop
            ("cycle-auth@1.0.0", "cycle-session", "cycle-session@1.0.0", ">=1.0.0"),
            ("cycle-session@1.0.0", "cycle-user", "cycle-user@1.0.0", ">=1.0.0"),
            ("cycle-user@1.0.0", "cycle-auth", "cycle-auth@1.0.0", ">=1.0.0"),
            # High blast-radius target
            ("payment-gateway@1.4.0", "critical-crypto", "critical-crypto@1.0.0", ">=1.0.0"),
            ("cycle-auth@1.0.0", "critical-crypto", "critical-crypto@1.0.0", ">=1.0.0"),
            ("data-ingest@1.0.0", "critical-crypto", "critical-crypto@1.0.0", ">=1.0.0"),
            ("web-portal@1.0.0", "critical-crypto", "critical-crypto@1.0.0", ">=1.0.0"),
        ]

        created_decls = 0
        for src_key, tgt_name, tgt_key, constraint in dependency_declarations:
            src_ver = versions[src_key]
            tgt_pkg = packages[tgt_name]
            tgt_ver = versions[tgt_key]
            _, decl_created = await repo.create_dependency_declaration_if_not_exists(
                source_version_id=src_ver.id,
                target_package_id=tgt_pkg.id,
                target_version_id=tgt_ver.id,
                version_constraint=constraint,
                dependency_type="runtime",
                resolution_status="resolved",
                resolution_source="pinned",
            )
            if decl_created:
                created_decls += 1

        if created_pkgs > 0 or created_decls > 0:
            await GraphRepository(db).bump_graph_revision("pypi")
        await db.commit()

        # Idempotently seed demonstration accounts for local/dev RBAC testing
        user_repo = UserRepository(db)
        demo_users = [
            ("developer@deptrace.dev", "developer", "dev123", "user"),
            ("analyst@deptrace.dev", "analyst", "analyst123", "analyst"),
            ("admin@deptrace.dev", "admin", "admin123", "admin"),
            ("superadmin@deptrace.dev", "superadmin", "superadmin123", "super_admin"),
        ]
        created_users = 0
        for email, uname, pw, role in demo_users:
            if not await user_repo.get_by_username(uname):
                await user_repo.create_user(
                    email=email,
                    username=uname,
                    hashed_password=hash_password(pw),
                    role=role,
                )
                created_users += 1
        await db.commit()

        print(
            f"[SUCCESS] Seeding complete! Packages: {len(packages)} ({created_pkgs} new), "
            f"versions: {len(versions)}, new dependency declarations: {created_decls}, "
            f"new demo users: {created_users}."
        )

    await close_db()


if __name__ == "__main__":
    asyncio.run(seed_data())
