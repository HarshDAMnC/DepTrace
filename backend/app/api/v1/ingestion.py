"""FastAPI router for durable asynchronous ingestion job endpoints."""

from __future__ import annotations

import logging
import math
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.dependencies import get_db, require_permission
from app.db.models.user import User
from app.repositories.ingestion_repository import IngestionRepository
from app.schemas.ingestion import (
    IngestionJobListResponse,
    IngestionJobResponse,
    IngestionRequest,
)
from app.services.audit_service import AuditService
from app.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/ingestion", tags=["ingestion"])


@router.post(
    "/start",
    response_model=IngestionJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue package metadata ingestion job",
)
async def start_ingestion(
    request_body: IngestionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission("ingestion:manage")),
):
    """Validate and queue a durable package ingestion job in PostgreSQL (returns 202 Accepted)."""
    service = IngestionService(db)
    job, is_dup = await service.enqueue_package_ingestion(
        package_name=request_body.package_name,
        ecosystem=request_body.ecosystem,
        max_depth=request_body.max_depth,
        requested_by_id=current_user.id,
    )
    await AuditService(db).log_event(
        action="ingestion_queued",
        target_type="ingestion_job",
        target_id=str(job.id),
        actor_user_id=current_user.id,
        actor_username=current_user.username,
        status="success",
        details={
            "package_name": request_body.package_name,
            "ecosystem": request_body.ecosystem,
            "deduplicated": is_dup,
            "execution_mode": get_settings().effective_ingestion_mode(),
        },
        ip_address=request.client.host if request.client else None,
    )

    # In serverless environments (e.g., Vercel) where no background daemon runs,
    # execute the claimed job within the invocation after recording it durably.
    if get_settings().effective_ingestion_mode() == "inline" and job.status in ("queued", "retrying"):
        job.status = "running"
        job.attempts += 1
        await db.flush()
        job = await service.process_job(job)

    return IngestionJobResponse.model_validate(job)


@router.get("/jobs/{job_id}", response_model=IngestionJobResponse)
async def get_ingestion_job(
    job_id: UUID,
    db: AsyncSession = Depends(get_db),
    _user: User = Depends(require_permission("ingestion:read")),
):
    """Get ingestion job status and result summary."""
    repo = IngestionRepository(db)
    job = await repo.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    return IngestionJobResponse.model_validate(job)


@router.get("/jobs", response_model=IngestionJobListResponse)
async def list_ingestion_jobs(
    job_status: str | None = Query(None, alias="status", description="Filter by status"),
    job_type: str | None = Query(None, description="Filter by job type"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _user: User = Depends(require_permission("ingestion:read")),
):
    """List ingestion jobs with optional filters."""
    repo = IngestionRepository(db)
    offset = (page - 1) * page_size
    jobs, total = await repo.list_jobs(
        status=job_status, job_type=job_type, offset=offset, limit=page_size
    )
    return IngestionJobListResponse(
        items=[IngestionJobResponse.model_validate(j) for j in jobs],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=math.ceil(total / page_size) if total > 0 else 0,
    )


@router.post("/jobs/{job_id}/cancel", response_model=IngestionJobResponse)
async def cancel_ingestion_job(
    job_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("ingestion:manage")),
):
    """Cancel a queued or retrying ingestion job."""
    repo = IngestionRepository(db)
    job = await repo.cancel_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    await AuditService(db).log_event(
        action="ingestion_cancelled",
        target_type="ingestion_job",
        target_id=str(job.id),
        actor_user_id=actor.id,
        actor_username=actor.username,
        status="success",
        ip_address=request.client.host if request.client else None,
    )
    return IngestionJobResponse.model_validate(job)


@router.post("/jobs/{job_id}/retry", response_model=IngestionJobResponse)
async def retry_ingestion_job(
    job_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("ingestion:manage")),
):
    """Requeue a failed or cancelled ingestion job."""
    repo = IngestionRepository(db)
    job = await repo.requeue_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    await AuditService(db).log_event(
        action="ingestion_retried",
        target_type="ingestion_job",
        target_id=str(job.id),
        actor_user_id=actor.id,
        actor_username=actor.username,
        status="success",
        ip_address=request.client.host if request.client else None,
    )
    return IngestionJobResponse.model_validate(job)


@router.post(
    "/process-pending",
    summary="Process queued ingestion jobs inline (serverless fallback)",
)
async def process_pending_jobs(
    limit: int = Query(3, ge=1, le=10),
    db: AsyncSession = Depends(get_db),
    _actor: User = Depends(require_permission("ingestion:manage")),
) -> dict:
    """Claim and process up to `limit` queued jobs within the request (useful without a worker daemon)."""
    repo = IngestionRepository(db)
    service = IngestionService(db)
    processed: list[dict] = []
    for _ in range(limit):
        job = await repo.claim_next_job()
        if not job:
            break
        done = await service.process_job(job)
        processed.append({"id": str(done.id), "package_name": done.package_name, "status": done.status})
    return {"processed_count": len(processed), "jobs": processed}
