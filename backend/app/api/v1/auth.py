"""Authentication and authorization API endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import (
    ROLE_PERMISSIONS,
    get_current_user,
    get_db,
    get_optional_user,
    get_permissions_for_role,
    require_role,
)
from app.db.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.user import (
    RefreshTokenRequest,
    RolePermissionsResponse,
    TokenResponse,
    UserCreate,
    UserLogin,
    UserOut,
    UserRoleUpdate,
    UserStatusUpdate,
)
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register new user account",
)
async def register_user(
    payload: UserCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Register a new user account with hashed password and role-based permissions."""
    service = AuthService(db)
    return await service.register(payload)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="User login with JWT authentication",
)
async def login_user(
    payload: UserLogin,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Authenticate with username/email and password, returning JWT access & refresh tokens."""
    service = AuthService(db)
    return await service.login(payload)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange refresh token for a new access token",
)
async def refresh_token(
    payload: RefreshTokenRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Validate refresh token and issue a new JWT access & refresh token pair."""
    service = AuthService(db)
    return await service.refresh_tokens(payload.refresh_token)


@router.get(
    "/me",
    response_model=UserOut,
    summary="Get current authenticated user profile",
)
async def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
) -> UserOut:
    """Return the currently authenticated user's profile."""
    return UserOut.model_validate(current_user)


@router.get(
    "/permissions",
    response_model=RolePermissionsResponse,
    summary="Inspect current caller role and RBAC capability matrix",
)
async def get_permissions(
    current_user: Annotated[User | None, Depends(get_optional_user)],
) -> RolePermissionsResponse:
    """Return the active role, granted permissions, and full RBAC matrix."""
    role = current_user.role if current_user else "guest"
    return RolePermissionsResponse(
        authenticated=current_user is not None,
        username=current_user.username if current_user else None,
        role=role,
        permissions=get_permissions_for_role(role),
        role_matrix=ROLE_PERMISSIONS,
    )


@router.get(
    "/users",
    response_model=list[UserOut],
    summary="List all user accounts (admin only)",
)
async def list_users(
    db: Annotated[AsyncSession, Depends(get_db)],
    _admin: Annotated[User, Depends(require_role("admin"))],
    limit: int = 50,
    offset: int = 0,
) -> list[UserOut]:
    """Retrieve all registered users. Restricted to administrators."""
    repo = UserRepository(db)
    users = await repo.list_users(limit=limit, offset=offset)
    return [UserOut.model_validate(u) for u in users]


@router.patch(
    "/users/{user_id}/role",
    response_model=UserOut,
    summary="Assign RBAC role to a user (admin only)",
)
async def update_user_role(
    user_id: UUID,
    payload: UserRoleUpdate,
    db: Annotated[AsyncSession, Depends(get_db)],
    admin_user: Annotated[User, Depends(require_role("admin"))],
) -> UserOut:
    """Promote or demote a user's role (`user`, `analyst`, `admin`)."""
    repo = UserRepository(db)
    user = await repo.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == admin_user.id and payload.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote their own active session role",
        )
    user.role = payload.role
    await db.flush()
    await db.refresh(user)
    return UserOut.model_validate(user)


@router.patch(
    "/users/{user_id}/status",
    response_model=UserOut,
    summary="Activate or deactivate a user account (admin only)",
)
async def update_user_status(
    user_id: UUID,
    payload: UserStatusUpdate,
    db: Annotated[AsyncSession, Depends(get_db)],
    admin_user: Annotated[User, Depends(require_role("admin"))],
) -> UserOut:
    """Enable or disable a user account."""
    repo = UserRepository(db)
    user = await repo.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == admin_user.id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account",
        )
    user.is_active = payload.is_active
    await db.flush()
    await db.refresh(user)
    return UserOut.model_validate(user)
