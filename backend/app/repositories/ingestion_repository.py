"""Repository (data-access) layer for durable PostgreSQL-backed IngestionJob queue."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.ingestion import IngestionJob

logger = logging.getLogger(__name__)


class IngestionRepository:
    """Async data-access object for durable ingestion jobs."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_job(
        self,
        job_type: str,
        payload: dict,
        max_attempts: int = 3,
        status: str = "queued",
        ecosystem: str = "pypi",
        package_name: str | None = None,
        idempotency_key: str | None = None,
        requested_by_id: UUID | None = None,
    ) -> IngestionJob:
        """Create a new ingestion job in durable storage."""
        now = datetime.now(timezone.utc)
        job = IngestionJob(
            job_type=job_type,
            status=status,
            ecosystem=ecosystem,
            package_name=package_name,
            idempotency_key=idempotency_key,
            requested_by_id=requested_by_id,
            payload=payload,
            max_attempts=max_attempts,
            attempts=0,
            next_run_at=now,
        )
        self.db.add(job)
        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def find_active_duplicate(
        self, package_name: str, ecosystem: str
    ) -> IngestionJob | None:
        """Return an already active job for the same package & ecosystem to prevent duplicate work."""
        stmt = (
            select(IngestionJob)
            .where(
                func.lower(IngestionJob.package_name) == package_name.strip().lower(),
                IngestionJob.ecosystem == ecosystem.lower(),
                IngestionJob.status.in_(["queued", "running", "retrying"]),
            )
            .order_by(IngestionJob.created_at.desc())
            .limit(1)
        )
        res = await self.db.execute(stmt)
        return res.scalar_one_or_none()

    async def get_job(self, job_id: UUID) -> IngestionJob | None:
        """Fetch a single ingestion job by primary key."""
        stmt = select(IngestionJob).where(IngestionJob.id == job_id)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def claim_next_job(self) -> IngestionJob | None:
        """Atomically claim the next ready job using FOR UPDATE SKIP LOCKED on PostgreSQL."""
        now = datetime.now(timezone.utc)
        dialect = self.db.bind.dialect.name if self.db.bind else "sqlite"

        stmt = (
            select(IngestionJob)
            .where(
                IngestionJob.status.in_(["queued", "retrying"]),
                or_(IngestionJob.next_run_at.is_(None), IngestionJob.next_run_at <= now),
            )
            .order_by(IngestionJob.created_at.asc())
            .limit(1)
        )
        if dialect == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        result = await self.db.execute(stmt)
        job = result.scalar_one_or_none()
        if job is None:
            return None

        job.status = "running"
        job.attempts += 1
        job.started_at = job.started_at or now
        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def mark_succeeded(
        self, job_id: UUID, result_summary: dict
    ) -> IngestionJob | None:
        job = await self.get_job(job_id)
        if job is None:
            return None
        job.status = "succeeded"
        job.result_summary = result_summary
        job.error_message = None
        job.completed_at = datetime.now(timezone.utc)
        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def mark_retry_or_failed(
        self,
        job_id: UUID,
        error_message: str,
        permanent: bool = False,
    ) -> IngestionJob | None:
        """Schedule exponential-backoff retry if attempts remain, else mark failed."""
        job = await self.get_job(job_id)
        if job is None:
            return None

        now = datetime.now(timezone.utc)
        job.error_message = error_message

        if not permanent and job.attempts < job.max_attempts:
            backoff_seconds = min(300, (2 ** max(0, job.attempts - 1)) * 5)
            job.status = "retrying"
            job.next_run_at = now + timedelta(seconds=backoff_seconds)
        else:
            job.status = "failed"
            job.completed_at = now

        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def cancel_job(self, job_id: UUID) -> IngestionJob | None:
        """Cancel a queued or retrying job."""
        job = await self.get_job(job_id)
        if job is None:
            return None
        if job.status in ("succeeded", "failed", "cancelled", "running"):
            return job
        job.status = "cancelled"
        job.completed_at = datetime.now(timezone.utc)
        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def requeue_job(self, job_id: UUID) -> IngestionJob | None:
        """Reset a failed or cancelled job back to queued for retry."""
        job = await self.get_job(job_id)
        if job is None:
            return None
        job.status = "queued"
        job.attempts = 0
        job.error_message = None
        job.completed_at = None
        job.next_run_at = datetime.now(timezone.utc)
        await self.db.flush()
        await self.db.refresh(job)
        return job

    async def recover_stale_running_jobs(self, stale_after_seconds: int = 300) -> int:
        """Recover jobs left in `running` state after a worker crash or restart."""
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=stale_after_seconds)
        stmt = select(IngestionJob).where(
            IngestionJob.status == "running",
            IngestionJob.started_at.is_not(None),
            IngestionJob.started_at < cutoff,
        )
        rows = (await self.db.execute(stmt)).scalars().all()
        recovered = 0
        now = datetime.now(timezone.utc)
        for job in rows:
            if job.attempts < job.max_attempts:
                job.status = "retrying"
                job.next_run_at = now
                job.error_message = "Recovered after worker interruption"
            else:
                job.status = "failed"
                job.completed_at = now
                job.error_message = "Exceeded max attempts after worker interruption"
            recovered += 1
        if recovered:
            await self.db.flush()
        return recovered

    async def update_job_status(
        self,
        job_id: UUID,
        status: str,
        error_message: str | None = None,
        result_summary: dict | None = None,
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
    ) -> IngestionJob | None:
        """Update job status explicitly."""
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

        count_stmt = select(func.count()).select_from(IngestionJob)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = (await self.db.execute(count_stmt)).scalar_one()

        items_stmt = select(IngestionJob).order_by(IngestionJob.created_at.desc())
        if filters:
            items_stmt = items_stmt.where(*filters)
        items_stmt = items_stmt.offset(offset).limit(limit)

        items = list((await self.db.execute(items_stmt)).scalars().all())
        return items, total
