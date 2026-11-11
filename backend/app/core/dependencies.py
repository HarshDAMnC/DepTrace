"""FastAPI dependency injection helpers."""

from collections.abc import AsyncGenerator, Iterable
from typing import Annotated, Callable
from uuid import UUID

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decode_access_token
from app.db.database import get_session_factory
from app.db.models.user import User
from app.repositories.user_repository import UserRepository

security = HTTPBearer(auto_error=False)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield a session and commit on success or roll back on failure."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def get_optional_user(
    auth: Annotated[HTTPAuthorizationCredentials | None, Security(security)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User | None:
    """Return an active user for a valid bearer token, otherwise None."""
    if not auth or not auth.credentials:
        return None
    try:
        payload = decode_access_token(auth.credentials)
        user_id_str = payload.get("sub")
        if not user_id_str:
            return None
        user = await UserRepository(db).get_by_id(UUID(user_id_str))
        return user if user and user.is_active else None
    except Exception:
        return None


async def get_current_user(
    auth: Annotated[HTTPAuthorizationCredentials | None, Security(security)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User:
    """Require a valid JWT and return the active account from the database."""
    if not auth or not auth.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_access_token(auth.credentials)
    user_id_str = payload.get("sub")
    if not user_id_str:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    try:
        user_id = UUID(user_id_str)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid user ID in token") from exc
    user = await UserRepository(db).get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="User account is deactivated")
    return user


def require_role(required_roles: str | Iterable[str]) -> Callable:
    """Require one of the specified roles; admins are included explicitly."""
    roles = {required_roles} if isinstance(required_roles, str) else set(required_roles)
    roles.add("admin")

    async def role_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if current_user.role not in roles:
            expected = ", ".join(sorted(roles - {"admin"}))
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation requires one of these roles: {expected} (or admin)",
            )
        return current_user

    return role_checker
