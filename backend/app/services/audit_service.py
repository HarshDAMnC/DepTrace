"""Security and administrative audit logging service."""

from __future__ import annotations

import logging
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.governance import AuditLog

logger = logging.getLogger(__name__)


class AuditService:
    """Persists security-sensitive events without ever storing secrets or tokens."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def log_event(
        self,
        *,
        action: str,
        target_type: str,
        target_id: str | None = None,
        actor_user_id: UUID | None = None,
        actor_username: str | None = None,
        status: str = "success",
        details: dict[str, Any] | None = None,
        ip_address: str | None = None,
    ) -> AuditLog:
        sanitized = _sanitize_details(details)
        entry = AuditLog(
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            action=action,
            target_type=target_type,
            target_id=target_id,
            status=status,
            details=sanitized,
            ip_address=ip_address,
        )
        self.db.add(entry)
        await self.db.flush()
        return entry

    async def list_logs(
        self,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditLog]:
        stmt = select(AuditLog).order_by(AuditLog.created_at.desc())
        if action:
            stmt = stmt.where(AuditLog.action == action)
        stmt = stmt.limit(limit).offset(offset)
        return list((await self.db.execute(stmt)).scalars().all())


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any] | None:
    if not details:
        return None
    forbidden_keys = {"password", "current_password", "hashed_password", "token", "access_token", "refresh_token", "secret"}
    return {
        k: ("[REDACTED]" if k.lower() in forbidden_keys else v)
        for k, v in details.items()
    }
