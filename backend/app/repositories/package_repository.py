"""Repository (data-access) layer for Package and PackageVersion models."""

from __future__ import annotations

import logging
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, func, update as sa_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.package import Package, PackageVersion
from app.db.models.dependency import DependencyDeclaration

logger = logging.getLogger(__name__)


class PackageRepository:
    """Async data-access object for packages and their versions."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    # ------------------------------------------------------------------
    # Package queries
    # ------------------------------------------------------------------

    async def get_by_id(self, package_id: UUID) -> Package | None:
        """Fetch a single package by primary key, eagerly loading versions."""
        stmt = (
            select(Package)
            .where(Package.id == package_id)
            .options(selectinload(Package.versions))
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_name_and_ecosystem(
        self, name: str, ecosystem: str
    ) -> Package | None:
        """Fetch a package by name (case-insensitive) and ecosystem."""
        stmt = select(Package).where(
            func.lower(Package.name) == name.lower(),
            Package.ecosystem == ecosystem,
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def search(
        self,
        query: str = "",
        ecosystem: str | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> tuple[list[Package], int]:
        """Search packages by name pattern with optional ecosystem filter.

        Returns a tuple of ``(items, total_count)``.
        """
        # Base filter
        filters = []
        if query:
            filters.append(Package.name.ilike(f"%{query}%"))
        if ecosystem:
            filters.append(Package.ecosystem == ecosystem)

        # Total count query
        count_stmt = select(func.count()).select_from(Package)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total_result = await self.db.execute(count_stmt)
        total = total_result.scalar_one()

        # Items query
        items_stmt = (
            select(Package)
            .where(*filters)
            .order_by(Package.name)
            .offset(offset)
            .limit(limit)
        ) if filters else (
            select(Package)
            .order_by(Package.name)
            .offset(offset)
            .limit(limit)
        )
        items_result = await self.db.execute(items_stmt)
        items = list(items_result.scalars().all())

        return items, total

    # ------------------------------------------------------------------
    # Package mutations
    # ------------------------------------------------------------------

    async def create(
        self,
        name: str,
        ecosystem: str,
        description: str | None = None,
        homepage_url: str | None = None,
        repository_url: str | None = None,
        latest_version: str | None = None,
    ) -> Package:
        """Create a new package record."""
        package = Package(
            name=name,
            ecosystem=ecosystem,
            description=description,
            homepage_url=homepage_url,
            repository_url=repository_url,
            latest_version=latest_version,
        )
        self.db.add(package)
        await self.db.flush()
        await self.db.refresh(package)
        return package

    async def update(self, package: Package, **kwargs) -> Package:
        """Update arbitrary fields on an existing package instance."""
        for key, value in kwargs.items():
            if hasattr(package, key):
                setattr(package, key, value)
        await self.db.flush()
        await self.db.refresh(package)
        return package

    async def upsert(
        self, name: str, ecosystem: str, **kwargs
    ) -> tuple[Package, bool]:
        """Get-or-create a package. Returns ``(package, created)``."""
        existing = await self.get_by_name_and_ecosystem(name, ecosystem)
        if existing:
            # Update with any new values
            if kwargs:
                await self.update(existing, **kwargs)
            return existing, False

        package = await self.create(name=name, ecosystem=ecosystem, **kwargs)
        return package, True

    # ------------------------------------------------------------------
    # Version helpers
    # ------------------------------------------------------------------

    async def create_version_if_not_exists(
        self,
        package_id: UUID,
        version: str,
        release_date: datetime | None = None,
        metadata_json: dict | None = None,
    ) -> tuple[PackageVersion, bool]:
        """Create a package version if it does not already exist.

        Returns ``(version_obj, created)``. Uses a SAVEPOINT so outer
        transactions are not invalidated by duplicate constraints.
        """
        stmt = select(PackageVersion).where(
            PackageVersion.package_id == package_id,
            PackageVersion.version == version,
        )
        result = await self.db.execute(stmt)
        existing = result.scalar_one_or_none()
        if existing:
            return existing, False

        try:
            async with self.db.begin_nested():
                pv = PackageVersion(
                    package_id=package_id,
                    version=version,
                    release_date=release_date,
                    metadata_json=metadata_json,
                )
                self.db.add(pv)
                await self.db.flush()
            await self.db.refresh(pv)
            return pv, True
        except IntegrityError:
            result = await self.db.execute(stmt)
            existing = result.scalar_one_or_none()
            if existing:
                return existing, False
            raise

    async def get_versions(
        self, package_id: UUID, offset: int = 0, limit: int = 50
    ) -> tuple[list[PackageVersion], int]:
        """Return paginated versions for a package, ordered by created_at desc."""
        # Count
        count_stmt = (
            select(func.count())
            .select_from(PackageVersion)
            .where(PackageVersion.package_id == package_id)
        )
        total_result = await self.db.execute(count_stmt)
        total = total_result.scalar_one()

        # Items
        items_stmt = (
            select(PackageVersion)
            .where(PackageVersion.package_id == package_id)
            .order_by(PackageVersion.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        items_result = await self.db.execute(items_stmt)
        items = list(items_result.scalars().all())

        return items, total

    # ------------------------------------------------------------------
    # Dependency Declaration helpers
    # ------------------------------------------------------------------

    async def create_dependency_declaration_if_not_exists(
        self,
        source_version_id: UUID,
        target_package_id: UUID,
        version_constraint: str | None = None,
        dependency_type: str = "requires_dist",
        target_version_id: UUID | None = None,
        environment_marker: str | None = None,
        resolution_status: str = "constraint_only",
        resolution_source: str | None = None,
    ) -> tuple[DependencyDeclaration, bool]:
        """Create a dependency declaration if an identical edge does not already exist."""
        stmt = select(DependencyDeclaration).where(
            DependencyDeclaration.source_version_id == source_version_id,
            DependencyDeclaration.target_package_id == target_package_id,
            DependencyDeclaration.dependency_type == dependency_type,
            DependencyDeclaration.version_constraint == version_constraint,
            DependencyDeclaration.environment_marker == environment_marker,
        )
        result = await self.db.execute(stmt)
        existing = result.scalars().first()
        if existing:
            if target_version_id and existing.target_version_id is None:
                existing.target_version_id = target_version_id
                existing.resolution_status = resolution_status
                existing.resolution_source = resolution_source
                await self.db.flush()
            return existing, False

        try:
            async with self.db.begin_nested():
                decl = DependencyDeclaration(
                    source_version_id=source_version_id,
                    target_package_id=target_package_id,
                    target_version_id=target_version_id,
                    version_constraint=version_constraint,
                    dependency_type=dependency_type,
                    environment_marker=environment_marker,
                    resolution_status=resolution_status,
                    resolution_source=resolution_source,
                )
                self.db.add(decl)
                await self.db.flush()
            await self.db.refresh(decl)
            return decl, True
        except IntegrityError:
            result = await self.db.execute(stmt)
            existing = result.scalars().first()
            if existing:
                return existing, False
            raise

    async def get_dependencies_for_version(
        self, version_id: UUID
    ) -> list[DependencyDeclaration]:
        """Fetch all dependency declarations originating from a package version."""
        stmt = (
            select(DependencyDeclaration)
            .where(DependencyDeclaration.source_version_id == version_id)
            .options(selectinload(DependencyDeclaration.target_package))
        )
        result = await self.db.execute(stmt)
        return list(result.scalars().all())

    async def get_all_ecosystem_declarations(
        self, ecosystem: str | None = None
    ) -> list[DependencyDeclaration]:
        """Fetch dependency declarations with their source version and target package."""
        stmt = (
            select(DependencyDeclaration)
            .join(DependencyDeclaration.target_package)
            .options(
                selectinload(DependencyDeclaration.source_version).selectinload(
                    PackageVersion.package
                ),
                selectinload(DependencyDeclaration.target_package),
            )
        )
        if ecosystem:
            stmt = stmt.where(Package.ecosystem == ecosystem)
        result = await self.db.execute(stmt)
        return list(result.scalars().all())
