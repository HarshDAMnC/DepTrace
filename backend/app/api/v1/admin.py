"""Administrative endpoints for Redis cache telemetry, job governance, and audit logs."""

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_db, require_permission
from app.db.models.user import User
from app.redis.client import cache_manager
from app.schemas.user import AuditLogOut
from app.services.audit_service import AuditService

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/cache/stats", summary="Inspect Redis cache hits, misses, ratio, and memory")
async def get_cache_stats(
    _actor: User = Depends(require_permission("cache:manage")),
):
    """Return live cache connection status, hit/miss ratio, latency, and active key count."""
    return await cache_manager.get_stats()


@router.post("/cache/flush", summary="Invalidate cached keys by prefix")
async def flush_cache(
    request: Request,
    prefix: str = Query("", description="Key prefix to invalidate (empty clears all DepTrace keys)"),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_permission("cache:manage")),
):
    """Invalidate cached entries matching prefix and log the administrative action."""
    removed = await cache_manager.invalidate_prefix(prefix)
    await AuditService(db).log_event(
        action="cache_flush",
        target_type="cache",
        target_id=prefix or "*",
        actor_user_id=actor.id,
        actor_username=actor.username,
        status="success",
        details={"invalidated_keys": removed},
        ip_address=request.client.host if request.client else None,
    )
    return {"prefix": prefix or "*", "invalidated_keys": removed}


@router.get(
    "/audit-logs",
    response_model=list[AuditLogOut],
    summary="List security and administrative audit logs",
)
async def list_audit_logs(
    action: str | None = Query(None, description="Filter by action name"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    _actor: User = Depends(require_permission("audit:read")),
) -> list[AuditLogOut]:
    """Return recent security and administrative audit events."""
    logs = await AuditService(db).list_logs(action=action, limit=limit, offset=offset)
    return [AuditLogOut.model_validate(entry) for entry in logs]
