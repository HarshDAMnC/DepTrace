"""FastAPI router for package endpoints."""

from __future__ import annotations

import logging
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_db
from app.schemas.package import PackageDetailResponse, PackageListResponse
from app.services.package_service import PackageService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/packages", tags=["packages"])


@router.get("/search", response_model=PackageListResponse)
async def search_packages(
    query: str = Query(
        "", max_length=255, description="Search query for package name"
    ),
    ecosystem: str | None = Query(
        None, pattern="^(pypi|npm)$", description="Filter by ecosystem"
    ),
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page"),
    db: AsyncSession = Depends(get_db),
):
    """Search packages by name with optional ecosystem filter."""
    service = PackageService(db)
    return await service.search_packages(
        query=query, ecosystem=ecosystem, page=page, page_size=page_size
    )


@router.get("/{package_id}", response_model=PackageDetailResponse)
async def get_package(
    package_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """Get package details with versions."""
    service = PackageService(db)
    result = await service.get_package(package_id)
    if not result:
        raise HTTPException(status_code=404, detail="Package not found")
    return result


@router.get("/{package_id}/versions")
async def get_package_versions(
    package_id: UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    """Get paginated versions for a package."""
    service = PackageService(db)
    result = await service.get_package_versions(
        package_id=package_id, page=page, page_size=page_size
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Package not found")
    return result
