"""Tests for Redis cache manager and graceful in-memory fallback."""

import asyncio
import pytest

from app.redis.client import CacheManager


@pytest.mark.asyncio
class TestCacheManager:
    """Test suite for caching and graceful degradation."""

    async def test_cache_set_and_get(self):
        cache = CacheManager()
        await cache.set("test:key1", {"status": "ok", "count": 42}, ttl_seconds=60)
        val = await cache.get("test:key1")
        assert val is not None
        assert val["status"] == "ok"
        assert val["count"] == 42

    async def test_cache_miss(self):
        cache = CacheManager()
        val = await cache.get("nonexistent:key")
        assert val is None

    async def test_cache_ttl_expiration(self):
        cache = CacheManager()
        # Set with 0 second TTL (expired immediately)
        await cache.set("test:exp", "ephemeral", ttl_seconds=0)
        await asyncio.sleep(0.05)
        val = await cache.get("test:exp")
        assert val is None

    async def test_cache_delete(self):
        cache = CacheManager()
        await cache.set("test:del", "data", ttl_seconds=60)
        assert await cache.get("test:del") == "data"
        await cache.delete("test:del")
        assert await cache.get("test:del") is None

    async def test_cache_invalidate_prefix(self):
        cache = CacheManager()
        await cache.set("graph:1", "g1", ttl_seconds=60)
        await cache.set("graph:2", "g2", ttl_seconds=60)
        await cache.set("other:1", "o1", ttl_seconds=60)

        count = await cache.invalidate_prefix("graph:")
        assert count >= 2
        assert await cache.get("graph:1") is None
        assert await cache.get("graph:2") is None
        assert await cache.get("other:1") == "o1"
