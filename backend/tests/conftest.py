"""Test configuration and fixtures."""

import os
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.dependencies import get_db
from app.core.rate_limit import rate_limiter
from app.core.rbac import ensure_rbac_seeded
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.db.models.dependency import DependencyDeclaration
from app.db.models.ingestion import IngestionJob
from app.db.models.package import Package, PackageVersion
from app.db.models.user import User
from app.db.models.project import Project, ProjectDependency
from app.db.models.vulnerability import Vulnerability
from app.main import create_app
from app.redis.client import cache_manager

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "sqlite+aiosqlite:///./test_deptrace.db")


@pytest_asyncio.fixture(scope="function")
async def test_engine():
    """Create an isolated database engine for testing."""
    engine = create_async_engine(
        TEST_DATABASE_URL,
        echo=False,
    )

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield engine

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

    await engine.dispose()

    if TEST_DATABASE_URL.startswith("sqlite") and os.path.exists("./test_deptrace.db"):
        try:
            os.remove("./test_deptrace.db")
        except OSError:
            pass


@pytest_asyncio.fixture(scope="function")
async def test_session(test_engine):
    """Create a database session bound to the test database."""
    session_factory = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with session_factory() as session:
        await ensure_rbac_seeded(session)
        await session.commit()
        yield session
        await session.rollback()


@pytest_asyncio.fixture(scope="function")
async def client(test_engine):
    """Create a test HTTP client with get_db overridden to use test database."""
    session_factory = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with session_factory() as seed_session:
        await ensure_rbac_seeded(seed_session)
        await seed_session.commit()

    app = create_app()

    async def override_get_db():
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    cache_manager._memory_cache.clear()
    cache_manager.reset_metrics()
    rate_limiter.clear()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    cache_manager._memory_cache.clear()
    cache_manager.reset_metrics()
    rate_limiter.clear()
    app.dependency_overrides.clear()


async def _create_role_headers(test_session: AsyncSession, username: str, role: str) -> dict[str, str]:
    user = User(
        id=uuid.uuid4(),
        email=f"{username}@example.com",
        username=username,
        hashed_password=hash_password("TestPass123!"),
        role=role,
        is_active=True,
    )
    test_session.add(user)
    await test_session.commit()
    await test_session.refresh(user)
    token = create_access_token({"sub": str(user.id), "username": user.username, "role": user.role})
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture
async def user_headers(test_session):
    return await _create_role_headers(test_session, "test_user", "user")


@pytest_asyncio.fixture
async def other_user_headers(test_session):
    return await _create_role_headers(test_session, "other_user", "user")


@pytest_asyncio.fixture
async def analyst_headers(test_session):
    return await _create_role_headers(test_session, "test_analyst", "analyst")


@pytest_asyncio.fixture
async def admin_headers(test_session):
    return await _create_role_headers(test_session, "test_admin", "admin")


@pytest_asyncio.fixture
async def super_admin_headers(test_session):
    return await _create_role_headers(test_session, "test_super_admin", "super_admin")


# ---- Sample Data Fixtures ----


@pytest_asyncio.fixture
async def sample_package(test_session):
    """Create a sample package in the database."""
    package = Package(
        id=uuid.uuid4(),
        name="fastapi",
        ecosystem="pypi",
        description="FastAPI framework",
        homepage_url="https://fastapi.tiangolo.com",
        repository_url="https://github.com/tiangolo/fastapi",
        latest_version="0.115.0",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    test_session.add(package)
    await test_session.commit()
    await test_session.refresh(package)
    return package


@pytest_asyncio.fixture
async def sample_package_with_versions(test_session):
    """Create a sample package with multiple versions."""
    package = Package(
        id=uuid.uuid4(),
        name="requests",
        ecosystem="pypi",
        description="HTTP library for Python",
        homepage_url="https://requests.readthedocs.io",
        repository_url="https://github.com/psf/requests",
        latest_version="2.31.0",
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    test_session.add(package)
    await test_session.flush()

    versions = []
    for v in ["2.28.0", "2.29.0", "2.30.0", "2.31.0"]:
        version = PackageVersion(
            id=uuid.uuid4(),
            package_id=package.id,
            version=v,
            release_date=datetime.now(timezone.utc),
            metadata_json={"python_requires": ">=3.7"},
            created_at=datetime.now(timezone.utc),
        )
        test_session.add(version)
        versions.append(version)

    await test_session.commit()
    await test_session.refresh(package)
    return package, versions


@pytest_asyncio.fixture
async def sample_dependency_graph(test_session):
    """Seed a sample dependency hierarchy in the test database:
       app-pkg -> service-pkg -> core-pkg
    """
    now = datetime.now(timezone.utc)
    pkg_app = Package(id=uuid.uuid4(), name="app-pkg", ecosystem="pypi", created_at=now, updated_at=now)
    pkg_service = Package(id=uuid.uuid4(), name="service-pkg", ecosystem="pypi", created_at=now, updated_at=now)
    pkg_core = Package(id=uuid.uuid4(), name="core-pkg", ecosystem="pypi", created_at=now, updated_at=now)

    test_session.add_all([pkg_app, pkg_service, pkg_core])
    await test_session.flush()

    ver_app = PackageVersion(id=uuid.uuid4(), package_id=pkg_app.id, version="1.0.0", created_at=now)
    ver_service = PackageVersion(id=uuid.uuid4(), package_id=pkg_service.id, version="1.0.0", created_at=now)
    ver_core = PackageVersion(id=uuid.uuid4(), package_id=pkg_core.id, version="1.0.0", created_at=now)

    test_session.add_all([ver_app, ver_service, ver_core])
    await test_session.flush()

    # app-pkg@1.0.0 -> service-pkg@1.0.0
    decl1 = DependencyDeclaration(
        id=uuid.uuid4(),
        source_version_id=ver_app.id,
        target_package_id=pkg_service.id,
        target_version_id=ver_service.id,
        version_constraint=">=1.0.0",
        resolution_status="resolved",
        resolution_source="pinned",
        created_at=now,
    )
    # service-pkg@1.0.0 -> core-pkg@1.0.0
    decl2 = DependencyDeclaration(
        id=uuid.uuid4(),
        source_version_id=ver_service.id,
        target_package_id=pkg_core.id,
        target_version_id=ver_core.id,
        version_constraint=">=1.0.0",
        resolution_status="resolved",
        resolution_source="pinned",
        created_at=now,
    )
    test_session.add_all([decl1, decl2])
    await test_session.commit()

    return {
        "app": pkg_app,
        "service": pkg_service,
        "core": pkg_core,
        "ver_app": ver_app,
        "ver_service": ver_service,
        "ver_core": ver_core,
    }


# ---- Mock Data for PyPI ----

MOCK_PYPI_RESPONSE = {
    "info": {
        "name": "flask",
        "summary": "A simple framework for building complex web applications.",
        "description": "Flask is a lightweight WSGI web application framework.",
        "version": "3.1.0",
        "home_page": "https://flask.palletsprojects.com",
        "project_urls": {
            "Repository": "https://github.com/pallets/flask",
            "Homepage": "https://flask.palletsprojects.com",
        },
        "requires_dist": [
            "Werkzeug>=3.1",
            "Jinja2>=3.1.2",
            "itsdangerous>=2.2",
            "click>=8.1.3",
            "blinker>=1.9",
        ],
        "requires_python": ">=3.9",
    },
    "releases": {
        "3.0.0": [
            {
                "upload_time_iso_8601": "2024-09-30T10:00:00Z",
                "requires_python": ">=3.9",
                "size": 101234,
                "packagetype": "sdist",
            }
        ],
        "3.1.0": [
            {
                "upload_time_iso_8601": "2025-02-14T10:00:00Z",
                "requires_python": ">=3.9",
                "size": 102567,
                "packagetype": "sdist",
            }
        ],
    },
}

MOCK_PYPI_RESPONSE_MINIMAL = {
    "info": {
        "name": "tiny-package",
        "summary": None,
        "description": None,
        "version": "0.1.0",
        "home_page": None,
        "project_urls": None,
        "requires_dist": None,
        "requires_python": None,
    },
    "releases": {
        "0.1.0": [],
    },
}
