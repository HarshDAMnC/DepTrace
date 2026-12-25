"""Durable PostgreSQL-backed background worker for package ingestion jobs.

Run as a standalone container/process:
    python -m app.workers.ingestion_worker
"""

from __future__ import annotations

import asyncio
import logging
import signal

from app.core.logging_config import setup_logging
from app.db.database import close_db, get_session_factory, init_db
from app.redis.client import cache_manager
from app.repositories.ingestion_repository import IngestionRepository
from app.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)


async def process_one_job(session_factory=None) -> bool:
    """Claim and process a single ready ingestion job. Returns True if a job ran."""
    factory = session_factory or get_session_factory()
    async with factory() as db:
        repo = IngestionRepository(db)
        job = await repo.claim_next_job()
        if job is None:
            await db.commit()
            return False
        await db.commit()
        job_id = job.id

    # Execute job in a fresh transaction so errors/retries persist cleanly
    async with factory() as db:
        repo = IngestionRepository(db)
        claimed = await repo.get_job(job_id)
        if claimed is None or claimed.status == "cancelled":
            await db.commit()
            return True
        service = IngestionService(db)
        await service.process_job(claimed)
        await db.commit()
    return True


async def recover_stale_jobs(session_factory=None) -> int:
    factory = session_factory or get_session_factory()
    async with factory() as db:
        repo = IngestionRepository(db)
        count = await repo.recover_stale_running_jobs()
        await db.commit()
        return count


async def run_worker_loop(poll_interval: float = 2.0) -> None:
    """Continuous worker loop with graceful shutdown on SIGINT/SIGTERM."""
    setup_logging()
    logger.info("Starting DepTrace durable ingestion worker...")
    await init_db()
    await cache_manager.init()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        recovered = await recover_stale_jobs()
        if recovered:
            logger.info("Recovered %d stale ingestion job(s) on startup", recovered)

        while not stop_event.is_set():
            try:
                worked = await process_one_job()
                if not worked:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=poll_interval)
                    except asyncio.TimeoutError:
                        pass
            except Exception:
                logger.exception("Unhandled error in ingestion worker iteration")
                await asyncio.sleep(poll_interval)
    finally:
        logger.info("Shutting down DepTrace ingestion worker...")
        await cache_manager.close()
        await close_db()


if __name__ == "__main__":
    asyncio.run(run_worker_loop())
