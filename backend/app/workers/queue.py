"""Task queue abstraction supporting Redis Lists/Streams with asyncio task fallback."""

import asyncio
import json
import logging
from typing import Any, Callable, Coroutine
from uuid import UUID

from app.redis.client import cache_manager

logger = logging.getLogger(__name__)

INGESTION_QUEUE_KEY = "deptrace:queue:ingestion"


class BackgroundWorkerQueue:
    """Manages background asynchronous processing of ingestion and analysis tasks."""

    def __init__(self) -> None:
        self._running_tasks: set[asyncio.Task] = set()

    async def enqueue_task(
        self,
        task_type: str,
        payload: dict[str, Any],
        async_executor: Callable[[], Coroutine[Any, Any, None]] | None = None,
    ) -> str:
        """Enqueue a background task.

        If Redis is active, pushes to Redis queue. Also spawns or delegates
        execution so the background job completes reliably.
        """
        task_data = {
            "type": task_type,
            "payload": payload,
        }

        # If Redis is connected, push to Redis queue
        if cache_manager._is_connected and cache_manager._redis:
            try:
                await cache_manager._redis.lpush(
                    INGESTION_QUEUE_KEY,
                    json.dumps(task_data, default=str),
                )
                logger.info("Enqueued task %s to Redis queue", task_type)
            except Exception as e:
                logger.warning("Failed to push to Redis queue: %s", e)

        # Execute asynchronously in the event loop so the request returns immediately
        if async_executor:
            task = asyncio.create_task(async_executor())
            self._running_tasks.add(task)
            task.add_done_callback(self._running_tasks.discard)

        return f"task-{payload.get('job_id', 'async')}"


task_queue = BackgroundWorkerQueue()
