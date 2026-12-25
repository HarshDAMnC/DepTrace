"""FastAPI dependency injection helpers for DB, JWT authentication, and granular RBAC."""

from collections.abc import AsyncGenerator
from typing import Annotated, Callable
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import (
    ROLE_HIERARCHY,
    ROLE_PERMISSIONS,
    get_db_permissions_for_role,
    get_permissions_for_role,
)
from app.core.security import decode_access_token
from app.db.database import get_session_factory
from app.db.models.user import User
from app.repositories.user_repository import UserRepository

security = HTTPBearer(auto_error=False)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield an async database session, committing on success or rolling back on error."""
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
    """Extract authenticated user if a valid access Bearer token is present, else None."""
    if not auth or not auth.credentials:
        return None

    try:
        payload = decode_access_token(auth.credentials, expected_type="access")
        user_id_str = payload.get("sub")
        if not user_id_str:
            return None
        repo = UserRepository(db)
        user = await repo.get_by_id(UUID(user_id_str))
        if not user or not user.is_active:
            return None
        return user
    except Exception:
        return None


async def get_current_user(
    auth: Annotated[HTTPAuthorizationCredentials | None, Security(security)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> User:
    """Require a valid JWT access Bearer token and return the active User."""
    if not auth or not auth.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(auth.credentials, expected_type="access")
    user_id_str = payload.get("sub")
    if not user_id_str:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
            headers={"WWW-Authenticate": "Bearer"},
        )

    repo = UserRepository(db)
    try:
        user_id = UUID(user_id_str)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user ID in token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = await repo.get_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated",
        )
    return user


def require_permission(permission_code: str) -> Callable:
    """Dependency factory enforcing granular DB-backed RBAC permissions at route boundaries."""

    async def permission_checker(
        current_user: Annotated[User, Depends(get_current_user)],
        db: Annotated[AsyncSession, Depends(get_db)],
    ) -> User:
        perms = await get_db_permissions_for_role(db, current_user.role)
        if permission_code not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission_code}' required (current role: '{current_user.role}')",
            )
        return current_user

    return permission_checker


def require_role(required_role: str) -> Callable:
    """Hierarchy helper retained for role-level checks where explicit role floor is needed."""
    required_level = ROLE_HIERARCHY.get(required_role, 99)

    async def role_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        user_level = ROLE_HIERARCHY.get(current_user.role, 0)
        if user_level < required_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Operation requires '{required_role}' role or higher "
                    f"(current role: '{current_user.role}')"
                ),
            )
        return current_user

    return role_checker


async def verify_step_up_header(
    current_user: User,
    x_step_up_token: str | None = Header(default=None, alias="X-Step-Up-Token"),
) -> bool:
    """Validate an X-Step-Up-Token JWT issued specifically to `current_user`."""
    if not x_step_up_token:
        return False
    payload = decode_access_token(x_step_up_token, expected_type="step_up")
    if payload.get("sub") != str(current_user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Step-up token does not belong to the authenticated actor",
        )
    return True
