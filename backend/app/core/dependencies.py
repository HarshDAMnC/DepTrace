"""FastAPI dependency injection helpers."""

from collections.abc import AsyncGenerator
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
    """Yield an async database session.

    The session is committed on successful completion of the request and
    rolled back if an exception occurs.
    """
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
    """Extract authenticated user if a valid Bearer token is present, else None."""
    if not auth or not auth.credentials:
        return None

    try:
        payload = decode_access_token(auth.credentials)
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
    """Require a valid JWT Bearer token and return the active User."""
    if not auth or not auth.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(auth.credentials)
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


ROLE_HIERARCHY: dict[str, int] = {
    "user": 1,
    "analyst": 2,
    "admin": 3,
}

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "guest": [
        "graph:read_topology",
        "packages:read",
        "osv:lookup",
    ],
    "user": [
        "graph:read_topology",
        "packages:read",
        "osv:lookup",
        "projects:create",
        "projects:read_own",
        "projects:delete_own",
    ],
    "analyst": [
        "graph:read_topology",
        "packages:read",
        "osv:lookup",
        "osv:scan",
        "projects:create",
        "projects:read_all",
        "projects:delete_own",
        "graph:blast_radius",
        "graph:simulate_custom",
        "graph:compare_traversal",
        "ingestion:run",
        "ingestion:read_jobs",
    ],
    "admin": [
        "graph:read_topology",
        "packages:read",
        "osv:lookup",
        "osv:scan",
        "projects:create",
        "projects:read_all",
        "projects:delete_any",
        "graph:blast_radius",
        "graph:simulate_custom",
        "graph:compare_traversal",
        "ingestion:run",
        "ingestion:read_jobs",
        "users:manage",
        "cache:manage",
    ],
}


def get_permissions_for_role(role: str) -> list[str]:
    """Return the capability list assigned to a given role."""
    return ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["guest"])


def require_role(required_role: str) -> Callable:
    """Dependency factory checking that the current user meets the minimum required role."""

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
