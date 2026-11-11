"""FastAPI router for package ingestion."""

from __future__ import annotations

import logging
import math
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_db, require_role
from app.db.models.user import User
from app.repositories.ingestion_repository import IngestionRepository
from app.schemas.ingestion import IngestionJobListResponse, IngestionJobResponse, IngestionRequest
from app.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/ingestion", tags=["ingestion"])


@router.post("/start", response_model=IngestionJobResponse, status_code=201)
async def start_ingestion(
    request: IngestionRequest,
    db: AsyncSession = Depends(get_db),
    _actor: Annotated[User, Depends(require_role(("analyst",))) ] = None,
):
    """Ingest PyPI metadata; catalog-wide mutations require analyst/admin access."""
    if request.ecosystem != "pypi":
        raise HTTPException(
            status_code=400,
            detail=f"Ecosystem '{request.ecosystem}' ingestion not yet supported",
        )
    job = await IngestionService(db).ingest_pypi_package(request.package_name)
    return IngestionJobResponse.model_validate(job)


@router.get("/jobs/{job_id}", response_model=IngestionJobResponse)
async def get_ingestion_job(job_id: UUID, db: AsyncSession = Depends(get_db)):
    job = await IngestionRepository(db).get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    return IngestionJobResponse.model_validate(job)


@router.get("/jobs", response_model=IngestionJobListResponse)
async def list_ingestion_jobs(
    status: str | None = Query(None, description="Filter by status"),
    job_type: str | None = Query(None, description="Filter by job type"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    repo = IngestionRepository(db)
    jobs, total = await repo.list_jobs(
        status=status, job_type=job_type, offset=(page - 1) * page_size, limit=page_size
    )
    return IngestionJobListResponse(
        items=[IngestionJobResponse.model_validate(job) for job in jobs],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=math.ceil(total / page_size) if total else 0,
    )
