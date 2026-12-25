"""Production Redis cache manager with stampede protection, hit/miss metrics, and graceful fallback."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Awaitable, Callable

import redis.asyncio as aioredis

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class CacheManager:
    """Async Redis caching layer with in-memory TTL fallback, singleflight locks, and telemetry."""

    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None
        self._is_connected: bool = False
        self._memory_cache: dict[str, tuple[Any, float]] = {}
        self._lock = asyncio.Lock()
        self._inflight_locks: dict[str, asyncio.Lock] = {}
        self._last_reconnect_attempt: float = 0.0

        # Operational metrics
        self._hits: int = 0
        self._misses: int = 0
        self._errors: int = 0
        self._total_latency_ms: float = 0.0
        self._ops_count: int = 0

    @property
    def is_connected(self) -> bool:
        return self._is_connected

    async def init(self) -> None:
        """Attempt connection to Redis."""
        settings = get_settings()
        if settings.is_serverless and "localhost" in settings.REDIS_URL:
            self._is_connected = False
            self._redis = None
            return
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

    async def _maybe_reconnect(self) -> None:
        """Periodically attempt reconnection when Redis was previously unavailable."""
        if self._is_connected:
            return
        now = time.monotonic()
        if now - self._last_reconnect_attempt < 15.0:
            return
        self._last_reconnect_attempt = now
        settings = get_settings()
        if "localhost" in settings.REDIS_URL and not self._redis:
            # Avoid noisy reconnect loops in unit tests when no Redis server is targeted
            return
        await self.init()

    async def close(self) -> None:
        """Close Redis connection."""
        if self._redis:
            try:
                await self._redis.aclose()
            except Exception:
                try:
                    await self._redis.close()
                except Exception:
                    pass
            self._is_connected = False
            self._redis = None

    def _record_latency(self, elapsed_ms: float) -> None:
        self._total_latency_ms += elapsed_ms
        self._ops_count += 1

    async def get(self, key: str) -> Any | None:
        """Retrieve a cached value by key, tracking hits/misses."""
        t0 = time.perf_counter()
        if self._is_connected and self._redis:
            try:
                raw = await self._redis.get(key)
                self._record_latency((time.perf_counter() - t0) * 1000)
                if raw is not None:
                    self._hits += 1
                    return json.loads(raw)
                self._misses += 1
                return None
            except Exception as exc:
                self._errors += 1
                self._is_connected = False
                logger.warning("Redis GET failed for %s: %s", key, exc)

        async with self._lock:
            entry = self._memory_cache.get(key)
            self._record_latency((time.perf_counter() - t0) * 1000)
            if entry:
                val, expire_at = entry
                if time.time() < expire_at:
                    self._hits += 1
                    return val
                del self._memory_cache[key]
        self._misses += 1
        return None

    async def set(self, key: str, value: Any, ttl_seconds: int = 300) -> bool:
        """Store a JSON-serializable value with a time-to-live."""
        t0 = time.perf_counter()
        serialized = json.dumps(value, default=str)

        if self._is_connected and self._redis:
            try:
                await self._redis.set(key, serialized, ex=max(1, ttl_seconds))
                self._record_latency((time.perf_counter() - t0) * 1000)
                return True
            except Exception as exc:
                self._errors += 1
                self._is_connected = False
                logger.warning("Redis SET failed for %s: %s", key, exc)

        async with self._lock:
            self._memory_cache[key] = (json.loads(serialized), time.time() + ttl_seconds)
            now = time.time()
            expired = [k for k, (_, exp) in self._memory_cache.items() if exp < now]
            for k in expired:
                del self._memory_cache[k]
        self._record_latency((time.perf_counter() - t0) * 1000)
        return True

    async def get_or_set(
        self,
        key: str,
        factory: Callable[[], Awaitable[Any]],
        ttl_seconds: int = 300,
    ) -> tuple[Any, bool]:
        """Cache-aside helper with per-key asyncio singleflight lock to prevent stampedes.

        Returns ``(value, cache_hit)``.
        """
        cached = await self.get(key)
        if cached is not None:
            return cached, True

        async with self._lock:
            key_lock = self._inflight_locks.setdefault(key, asyncio.Lock())

        async with key_lock:
            # Double-check after acquiring lock
            cached_again = await self.get(key)
            if cached_again is not None:
                return cached_again, True

            value = await factory()
            if value is not None:
                await self.set(key, value, ttl_seconds=ttl_seconds)
            return value, False

    async def delete(self, key: str) -> None:
        """Delete a cache key."""
        if self._is_connected and self._redis:
            try:
                await self._redis.delete(key)
            except Exception:
                self._errors += 1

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
            except Exception as exc:
                self._errors += 1
                logger.warning("Redis prefix scan failed: %s", exc)

        async with self._lock:
            matching = [k for k in self._memory_cache if k.startswith(prefix)]
            for k in matching:
                self._memory_cache.pop(k, None)
                count += 1
        return count

    def reset_metrics(self) -> None:
        self._hits = 0
        self._misses = 0
        self._errors = 0
        self._total_latency_ms = 0.0
        self._ops_count = 0

    async def get_stats(self) -> dict[str, Any]:
        """Return live telemetry including hit ratio, latency, backend, and memory."""
        total = self._hits + self._misses
        hit_ratio = round(self._hits / total, 4) if total > 0 else 0.0
        avg_latency = round(self._total_latency_ms / self._ops_count, 3) if self._ops_count > 0 else 0.0

        base = {
            "hits": self._hits,
            "misses": self._misses,
            "hit_ratio": hit_ratio,
            "errors": self._errors,
            "avg_latency_ms": avg_latency,
        }

        if self._is_connected and self._redis:
            try:
                dbsize = await self._redis.dbsize()
                info = await self._redis.info("memory")
                return {
                    **base,
                    "connected": True,
                    "backend": "redis",
                    "key_count": dbsize,
                    "used_memory_human": info.get("used_memory_human", "unknown"),
                }
            except Exception as exc:
                self._errors += 1
                logger.warning("Redis stats check failed: %s", exc)

        async with self._lock:
            now = time.time()
            active_keys = sum(1 for _, (_, exp) in self._memory_cache.items() if exp >= now)
        return {
            **base,
            "connected": False,
            "backend": "in-memory-fallback",
            "key_count": active_keys,
            "used_memory_human": "in-process",
        }


cache_manager = CacheManager()
