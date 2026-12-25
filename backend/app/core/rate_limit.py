"""Redis-backed fixed-window rate limiter with in-memory fallback."""

from __future__ import annotations

import asyncio
import time
from fastapi import HTTPException, Request, status

from app.core.config import get_settings
from app.redis.client import cache_manager


class RateLimiter:
    """Rate limiter protecting authentication and privileged administrative endpoints."""

    def __init__(self) -> None:
        self._memory_buckets: dict[str, tuple[int, float]] = {}
        self._lock = asyncio.Lock()

    def clear(self) -> None:
        self._memory_buckets.clear()

    async def check(self, bucket_key: str, max_requests: int, window_seconds: int = 60) -> None:
        settings = get_settings()
        if not settings.RATE_LIMIT_ENABLED:
            return

        if cache_manager._is_connected and cache_manager._redis:
            try:
                redis_key = f"ratelimit:{bucket_key}"
                count = await cache_manager._redis.incr(redis_key)
                if count == 1:
                    await cache_manager._redis.expire(redis_key, window_seconds)
                if count > max_requests:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=f"Rate limit exceeded ({max_requests} requests per {window_seconds}s). Try again later.",
                    )
                return
            except HTTPException:
                raise
            except Exception:
                pass

        now = time.time()
        async with self._lock:
            count, expires_at = self._memory_buckets.get(bucket_key, (0, now + window_seconds))
            if now > expires_at:
                count = 0
                expires_at = now + window_seconds
            count += 1
            self._memory_buckets[bucket_key] = (count, expires_at)
            if count > max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Rate limit exceeded ({max_requests} requests per {window_seconds}s). Try again later.",
                )


rate_limiter = RateLimiter()


def rate_limit(scope: str, max_requests: int = 30, window_seconds: int = 60):
    """FastAPI dependency enforcing rate limit per client IP and scope."""

    async def _limiter(request: Request) -> None:
        client_host = request.client.host if request.client else "unknown"
        await rate_limiter.check(f"{scope}:{client_host}", max_requests, window_seconds)

    return _limiter
