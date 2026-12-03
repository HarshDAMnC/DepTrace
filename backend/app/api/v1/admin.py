"""Administrative endpoints for Redis cache and platform operations."""

from fastapi import APIRouter, Depends, Query

from app.core.dependencies import require_role
from app.db.models.user import User
from app.redis.client import cache_manager

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/cache/stats", summary="Inspect Redis/in-memory cache telemetry (admin only)")
async def get_cache_stats(
    _admin: User = Depends(require_role("admin")),
):
    """Return live cache connection status, backend type, and active key count."""
    return await cache_manager.get_stats()


@router.post("/cache/flush", summary="Invalidate cached keys by prefix (admin only)")
async def flush_cache(
    prefix: str = Query("", description="Key prefix to invalidate (empty clears all DepTrace cache keys)"),
    _admin: User = Depends(require_role("admin")),
):
    """Invalidate cached entries matching prefix (e.g. 'graph:', 'osv:', 'suggest:')."""
    removed = await cache_manager.invalidate_prefix(prefix)
    return {"prefix": prefix or "*", "invalidated_keys": removed}
