"""Tests for database models and constraints."""

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.db.models.ingestion import IngestionJob
from app.db.models.package import Package, PackageVersion


class TestPackageModel:
    """Tests for the Package model."""

    @pytest.mark.asyncio
    async def test_create_package(self, test_session):
        """Test creating a basic package."""
        package = Package(
            name="test-package",
            ecosystem="pypi",
            description="A test package",
        )
        test_session.add(package)
        await test_session.commit()
        await test_session.refresh(package)

        assert package.id is not None
        assert package.name == "test-package"
        assert package.ecosystem == "pypi"
        assert package.created_at is not None
        assert package.updated_at is not None

    @pytest.mark.asyncio
    async def test_unique_constraint_name_ecosystem(self, test_session):
        """Test that duplicate name+ecosystem is rejected."""
        pkg1 = Package(name="duplicate-pkg", ecosystem="pypi")
        test_session.add(pkg1)
        await test_session.commit()

        pkg2 = Package(name="duplicate-pkg", ecosystem="pypi")
        test_session.add(pkg2)
        with pytest.raises(IntegrityError):
            await test_session.commit()
        await test_session.rollback()

    @pytest.mark.asyncio
    async def test_same_name_different_ecosystem(self, test_session):
        """Test that same name in different ecosystems is allowed."""
        pkg1 = Package(name="lodash", ecosystem="pypi")
        pkg2 = Package(name="lodash", ecosystem="npm")
        test_session.add_all([pkg1, pkg2])
        await test_session.commit()

        result = await test_session.execute(
            select(Package).where(Package.name == "lodash")
        )
        packages = result.scalars().all()
        assert len(packages) == 2

    @pytest.mark.asyncio
    async def test_default_values(self, test_session):
        """Test that default values are set correctly."""
        package = Package(name="defaults-test", ecosystem="npm")
        test_session.add(package)
        await test_session.commit()
        await test_session.refresh(package)

        assert package.description is None
        assert package.homepage_url is None
        assert package.repository_url is None
        assert package.latest_version is None


class TestPackageVersionModel:
    """Tests for the PackageVersion model."""

    @pytest.mark.asyncio
    async def test_create_version(self, test_session):
        """Test creating a package version."""
        package = Package(name="ver-test-pkg", ecosystem="pypi")
        test_session.add(package)
        await test_session.flush()

        version = PackageVersion(
            package_id=package.id,
            version="1.0.0",
            release_date=datetime.now(timezone.utc),
            metadata_json={"python_requires": ">=3.8"},
        )
        test_session.add(version)
        await test_session.commit()
        await test_session.refresh(version)

        assert version.id is not None
        assert version.package_id == package.id
        assert version.version == "1.0.0"

    @pytest.mark.asyncio
    async def test_unique_version_per_package(self, test_session):
        """Test that duplicate version for same package is rejected."""
        package = Package(name="unique-ver-pkg", ecosystem="pypi")
        test_session.add(package)
        await test_session.flush()

        v1 = PackageVersion(package_id=package.id, version="1.0.0")
        test_session.add(v1)
        await test_session.commit()

        v2 = PackageVersion(package_id=package.id, version="1.0.0")
        test_session.add(v2)
        with pytest.raises(IntegrityError):
            await test_session.commit()
        await test_session.rollback()

    @pytest.mark.asyncio
    async def test_relationship_package_to_versions(
        self, test_session, sample_package_with_versions
    ):
        """Test the package-versions relationship."""
        package, versions = sample_package_with_versions

        result = await test_session.execute(
            select(Package).where(Package.id == package.id)
        )
        fetched_package = result.scalar_one()
        assert fetched_package.name == "requests"
        assert len(fetched_package.versions) == 4


class TestIngestionJobModel:
    """Tests for the IngestionJob model."""

    @pytest.mark.asyncio
    async def test_create_ingestion_job(self, test_session):
        """Test creating an ingestion job."""
        job = IngestionJob(
            job_type="pypi_package_ingest",
            payload={"package_name": "flask", "ecosystem": "pypi"},
        )
        test_session.add(job)
        await test_session.commit()
        await test_session.refresh(job)

        assert job.id is not None
        assert job.status == "pending"
        assert job.attempts == 0
        assert job.max_attempts == 3
        assert job.error_message is None
        assert job.started_at is None
        assert job.completed_at is None

    @pytest.mark.asyncio
    async def test_job_default_status(self, test_session):
        """Test that default status is 'pending'."""
        job = IngestionJob(
            job_type="npm_package_ingest",
            payload={"package_name": "lodash", "ecosystem": "npm"},
        )
        test_session.add(job)
        await test_session.commit()
        await test_session.refresh(job)

        assert job.status == "pending"
