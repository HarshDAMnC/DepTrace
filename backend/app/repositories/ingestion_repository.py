"""Repository (data-access) layer for IngestionJob model."""

from __future__ import annotations

import logging
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.ingestion import IngestionJob

logger = logging.getLogger(__name__)


class IngestionRepository:
    """Async data-access object for ingestion jobs."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_job(
        self,
        job_type: str,
        payload: dict,
        max_attempts: int = 3,
    ) -> IngestionJob:
        """Create a new ingestion job in *pending* state."""
        job = IngestionJob(
            job_type=job_type,
            status="pending",
            payload=payload,
            max_attempts=max_attempts,
            attempts=0,
        )
        self.db.add(job)
        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def get_job(self, job_id: UUID) -> IngestionJob | None:
        """Fetch a single ingestion job by its primary key."""
        stmt = select(IngestionJob).where(IngestionJob.id == job_id)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def update_job_status(
        self,
        job_id: UUID,
        status: str,
        error_message: str | None = None,
        result_summary: dict | None = None,
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
    ) -> IngestionJob | None:
        """Update the status of an ingestion job and increment attempts."""
        job = await self.get_job(job_id)
        if job is None:
            return None

        job.status = status
        job.attempts = job.attempts + 1

        if error_message is not None:
            job.error_message = error_message
        if result_summary is not None:
            job.result_summary = result_summary
        if started_at is not None:
            job.started_at = started_at
        if completed_at is not None:
            job.completed_at = completed_at

        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def list_jobs(
        self,
        status: str | None = None,
        job_type: str | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> tuple[list[IngestionJob], int]:
        """List ingestion jobs with optional filters, paginated, newest first."""
        filters = []
        if status is not None:
            filters.append(IngestionJob.status == status)
        if job_type is not None:
            filters.append(IngestionJob.job_type == job_type)

        # Total count
        count_stmt = select(func.count()).select_from(IngestionJob)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total_result = await self.db.execute(count_stmt)
        total = total_result.scalar_one()

        # Items
        items_stmt = select(IngestionJob).order_by(IngestionJob.created_at.desc())
        if filters:
            items_stmt = items_stmt.where(*filters)
        items_stmt = items_stmt.offset(offset).limit(limit)

        items_result = await self.db.execute(items_stmt)
        items = list(items_result.scalars().all())

        return items, total
