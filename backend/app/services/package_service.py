"""Business-logic service for package queries and operations."""

from __future__ import annotations

import logging
import math
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.repositories.package_repository import PackageRepository
from app.schemas.package import (
    PackageDetailResponse,
    PackageListResponse,
    PackageResponse,
    PackageVersionResponse,
)

logger = logging.getLogger(__name__)


class PackageService:
    """Business logic for package operations."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.package_repo = PackageRepository(db)

    async def search_packages(
        self,
        query: str = "",
        ecosystem: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> PackageListResponse:
        """Search packages with pagination."""
        offset = (page - 1) * page_size
        packages, total = await self.package_repo.search(
            query=query, ecosystem=ecosystem, offset=offset, limit=page_size
        )

        return PackageListResponse(
            items=[PackageResponse.model_validate(pkg) for pkg in packages],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=math.ceil(total / page_size) if total > 0 else 0,
        )

    async def get_package(self, package_id: UUID) -> PackageDetailResponse | None:
        """Get package with versions."""
        package = await self.package_repo.get_by_id(package_id)
        if not package:
            return None
        return PackageDetailResponse.model_validate(package)

    async def get_package_versions(
        self, package_id: UUID, page: int = 1, page_size: int = 50
    ) -> dict | None:
        """Get paginated versions for a package."""
        # First check package exists
        package = await self.package_repo.get_by_id(package_id)
        if not package:
            return None

        offset = (page - 1) * page_size
        versions, total = await self.package_repo.get_versions(
            package_id=package_id, offset=offset, limit=page_size
        )

        return {
            "items": [PackageVersionResponse.model_validate(v) for v in versions],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": math.ceil(total / page_size) if total > 0 else 0,
        }
