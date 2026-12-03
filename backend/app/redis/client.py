"""Redis connection manager with graceful in-memory fallback."""

import asyncio
import functools
import json
import logging
import time
from typing import Any, Callable

import redis.asyncio as aioredis
from app.core.config import get_settings

logger = logging.getLogger(__name__)


class CacheManager:
    """Production Redis caching manager with automatic in-memory fallback.

    Ensures that if Redis server is temporarily unreachable or offline in
    development, the system degrades gracefully without dropping requests.
    """

    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None
        self._is_connected: bool = False
        self._memory_cache: dict[str, tuple[Any, float]] = {}  # key -> (data, expire_at)
        self._lock = asyncio.Lock()

    async def init(self) -> None:
        """Attempt connection to Redis."""
        settings = get_settings()
        try:
            client = aioredis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_timeout=2.0,
                socket_connect_timeout=2.0,
            )
            await client.ping()
            self._redis = client
            self._is_connected = True
            logger.info("Connected to Redis cache at %s", settings.REDIS_URL)
        except Exception as exc:
            self._is_connected = False
            self._redis = None
            logger.warning(
                "Redis unavailable (%s). Falling back to in-memory TTL cache.",
                exc,
            )

    async def close(self) -> None:
        """Close Redis connection."""
        if self._redis:
            await self._redis.close()
            self._is_connected = False
            self._redis = None

    async def get(self, key: str) -> Any | None:
        """Retrieve a cached value by key."""
        if self._is_connected and self._redis:
            try:
                raw = await self._redis.get(key)
                if raw is not None:
                    return json.loads(raw)
            except Exception as e:
                logger.warning("Redis GET failed for %s: %s", key, e)

        # Fallback to in-memory
        async with self._lock:
            entry = self._memory_cache.get(key)
            if entry:
                val, expire_at = entry
                if time.time() < expire_at:
                    return val
                else:
                    del self._memory_cache[key]
            return None

    async def set(self, key: str, value: Any, ttl_seconds: int = 300) -> bool:
        """Store a JSON-serializable value with a time-to-live."""
        serialized = json.dumps(value, default=str)

        if self._is_connected and self._redis:
            try:
                await self._redis.set(key, serialized, ex=ttl_seconds)
                return True
            except Exception as e:
                logger.warning("Redis SET failed for %s: %s", key, e)

        # Fallback to in-memory
        async with self._lock:
            self._memory_cache[key] = (value, time.time() + ttl_seconds)
            # Evict expired items periodically
            now = time.time()
            expired = [k for k, (_, exp) in self._memory_cache.items() if exp < now]
            for k in expired:
                del self._memory_cache[k]
        return True

    async def delete(self, key: str) -> None:
        """Delete a cache key."""
        if self._is_connected and self._redis:
            try:
                await self._redis.delete(key)
            except Exception:
                pass

        async with self._lock:
            self._memory_cache.pop(key, None)

    async def invalidate_prefix(self, prefix: str) -> int:
        """Invalidate all keys starting with prefix."""
        count = 0
        if self._is_connected and self._redis:
            try:
                async for key in self._redis.scan_iter(f"{prefix}*"):
                    await self._redis.delete(key)
                    count += 1
            except Exception as e:
                logger.warning("Redis prefix scan failed: %s", e)

        async with self._lock:
            matching = [k for k in self._memory_cache if k.startswith(prefix)]
            for k in matching:
                self._memory_cache.pop(k, None)
                count += 1
        return count

    async def get_stats(self) -> dict[str, Any]:
        """Return live telemetry about the Redis or in-memory fallback cache."""
        if self._is_connected and self._redis:
            try:
                dbsize = await self._redis.dbsize()
                info = await self._redis.info("memory")
                return {
                    "connected": True,
                    "backend": "redis",
                    "key_count": dbsize,
                    "used_memory_human": info.get("used_memory_human", "unknown"),
                }
            except Exception as exc:
                logger.warning("Redis stats check failed: %s", exc)

        async with self._lock:
            now = time.time()
            active_keys = sum(1 for _, (_, exp) in self._memory_cache.items() if exp >= now)
        return {
            "connected": False,
            "backend": "in-memory-fallback",
            "key_count": active_keys,
            "used_memory_human": "in-process",
        }


# Global cache instance
cache_manager = CacheManager()


def cache_response(prefix: str, ttl_seconds: int = 300):
    """Decorator to cache async endpoint or service results."""

    def decorator(func: Callable):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            # Build cache key from args & kwargs
            arg_str = ":".join(str(a) for a in args if not hasattr(a, "__class__") or a.__class__.__name__ not in ("AsyncSession", "Request"))
            kw_str = ":".join(f"{k}={v}" for k, v in sorted(kwargs.items()) if k not in ("db", "session"))
            cache_key = f"{prefix}:{func.__name__}:{arg_str}:{kw_str}"

            cached = await cache_manager.get(cache_key)
            if cached is not None:
                return cached

            result = await func(*args, **kwargs)
            if result is not None:
                try:
                    await cache_manager.set(cache_key, result, ttl_seconds=ttl_seconds)
                except Exception:
                    pass
            return result

        return wrapper

    return decorator
