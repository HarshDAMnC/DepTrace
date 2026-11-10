"""Seed synthetic and curated real-world demonstration data for DepTrace.

Creates:
1. Web stack dependency tree (web-portal -> fastapi -> starlette -> anyio -> idna)
2. Diamond dependency tree (analytics-service -> data-ingest, data-transform -> core-logging -> base-utils)
3. Circular dependency loop (cycle-auth -> cycle-session -> cycle-user -> cycle-auth)
4. High blast-radius target (critical-crypto)
"""

import asyncio
import os
import sys
import uuid
from datetime import datetime, timezone

# Ensure backend root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.database import get_session_factory, init_db, close_db
from app.db.models.package import Package, PackageVersion
from app.db.models.dependency import DependencyDeclaration


async def seed_data() -> None:
    print("[*] Initializing database for seeding...")
    await init_db()
    factory = get_session_factory()

    async with factory() as db:
        print("[*] Creating packages and versions...")

        # Helper to create package & version
        packages: dict[str, Package] = {}
        versions: dict[str, PackageVersion] = {}

        package_specs = [
            # Real-world ecosystem packages
            ("web-portal", "pypi", "1.0.0", "Main customer web portal"),
            ("fastapi", "pypi", "0.115.0", "Modern, fast web framework for Python"),
            ("starlette", "pypi", "0.38.0", "The little ASGI framework that shines"),
            ("pydantic", "pypi", "2.9.0", "Data validation using Python type hints"),
            ("anyio", "pypi", "4.4.0", "High level asynchronous concurrency networking framework"),
            ("sniffio", "pypi", "1.3.1", "Sniff out which async library your code is running under"),
            ("idna", "pypi", "3.8", "Internationalized Domain Names in Applications"),
            ("requests", "pypi", "2.32.3", "Python HTTP for Humans"),
            ("urllib3", "pypi", "2.2.2", "HTTP library with thread-safe connection pooling"),
            # Diamond dependency packages
            ("analytics-service", "pypi", "2.0.0", "Batch and real-time analytics microservice"),
            ("data-ingest", "pypi", "1.0.0", "Data pipeline ingestion worker"),
            ("data-transform", "pypi", "1.0.0", "Data normalization and cleaning"),
            ("core-logging", "pypi", "1.2.0", "Structured centralized logging framework"),
            ("base-utils", "pypi", "0.9.0", "Common string and math utility library"),
            # Cyclic dependency packages
            ("cycle-auth", "pypi", "1.0.0", "Authentication service (cyclic test fixture)"),
            ("cycle-session", "pypi", "1.0.0", "Session storage service (cyclic test fixture)"),
            ("cycle-user", "pypi", "1.0.0", "User account profile service (cyclic test fixture)"),
            # High blast radius package
            ("critical-crypto", "pypi", "1.0.0", "Cryptographic key derivation and hashing module"),
            ("payment-gateway", "pypi", "1.4.0", "Payment processing integration service"),
        ]

        now = datetime.now(timezone.utc)

        for name, eco, ver_str, desc in package_specs:
            pkg = Package(
                id=uuid.uuid4(),
                name=name,
                ecosystem=eco,
                description=desc,
                homepage_url=f"https://github.com/demo/{name}",
                repository_url=f"https://github.com/demo/{name}",
                latest_version=ver_str,
                created_at=now,
                updated_at=now,
            )
            db.add(pkg)
            packages[name] = pkg
            await db.flush()

            ver = PackageVersion(
                id=uuid.uuid4(),
                package_id=pkg.id,
                version=ver_str,
                release_date=now,
                metadata_json={"summary": desc},
                created_at=now,
            )
            db.add(ver)
            versions[name] = ver
            await db.flush()

        print("[*] Creating dependency declarations...")

        # Helper to declare dependency: source_pkg → target_pkg
        dependency_declarations = [
            # 1. Web Portal Chain
            ("web-portal", "fastapi", ">=0.115.0"),
            ("web-portal", "requests", ">=2.30.0"),
            ("fastapi", "starlette", ">=0.38.0,<0.40.0"),
            ("fastapi", "pydantic", ">=2.0.0,<3.0.0"),
            ("starlette", "anyio", ">=4.0.0"),
            ("anyio", "sniffio", ">=1.1"),
            ("anyio", "idna", ">=3.0"),
            ("requests", "urllib3", ">=2.0.0"),
            # 2. Diamond Tree
            ("analytics-service", "data-ingest", ">=1.0.0"),
            ("analytics-service", "data-transform", ">=1.0.0"),
            ("data-ingest", "core-logging", ">=1.0.0"),
            ("data-transform", "core-logging", ">=1.0.0"),
            ("core-logging", "base-utils", ">=0.8.0"),
            # 3. Circular Loop: auth -> session -> user -> auth
            ("cycle-auth", "cycle-session", ">=1.0.0"),
            ("cycle-session", "cycle-user", ">=1.0.0"),
            ("cycle-user", "cycle-auth", ">=1.0.0"),
            # 4. Critical Crypto (High blast radius: multiple systems rely upon it)
            ("payment-gateway", "critical-crypto", ">=1.0.0"),
            ("cycle-auth", "critical-crypto", ">=1.0.0"),
            ("data-ingest", "critical-crypto", ">=1.0.0"),
            ("web-portal", "critical-crypto", ">=1.0.0"),
        ]

        count = 0
        for src_name, tgt_name, constraint in dependency_declarations:
            src_ver = versions[src_name]
            tgt_pkg = packages[tgt_name]

            decl = DependencyDeclaration(
                id=uuid.uuid4(),
                source_version_id=src_ver.id,
                target_package_id=tgt_pkg.id,
                version_constraint=constraint,
                dependency_type="requires_dist",
                created_at=now,
            )
            db.add(decl)
            count += 1

        await db.commit()
        print(f"[SUCCESS] Seeding complete! Created {len(packages)} packages and {count} dependency declarations.")
        print("\nDemonstration Nodes to Explore:")
        print(f"  - Blast Radius Target: 'critical-crypto' (ID: {packages['critical-crypto'].id})")
        print(f"  - Deep Tree Root:      'web-portal'      (ID: {packages['web-portal'].id})")
        print(f"  - Diamond Tree Root:   'analytics-service' (ID: {packages['analytics-service'].id})")
        print(f"  - Cycle Target:        'cycle-auth'      (ID: {packages['cycle-auth'].id})")

    await close_db()


if __name__ == "__main__":
    asyncio.run(seed_data())
