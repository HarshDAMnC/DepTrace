"""Authentication, step-up re-authentication, RBAC user management, and permissions endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import (
    get_current_user,
    get_db,
    get_optional_user,
    require_permission,
    verify_step_up_header,
)
from app.core.rate_limit import rate_limit
from app.core.rbac import ROLE_PERMISSIONS, get_db_permissions_for_role
from app.core.security import verify_password
from app.db.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.user import (
    GoogleOAuthLoginRequest,
    RefreshTokenRequest,
    RolePermissionsResponse,
    StepUpRequest,
    StepUpResponse,
    TokenResponse,
    UserCreate,
    UserLogin,
    UserOut,
    UserRoleUpdate,
    UserStatusUpdate,
)
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register new standard user account",
    dependencies=[Depends(rate_limit("auth_register", max_requests=20, window_seconds=60))],
)
async def register_user(
    payload: UserCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Register a new standard `user` account. Privileged roles are rejected."""
    service = AuthService(db)
    return await service.register(payload)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="User login with JWT access and rotated refresh tokens",
    dependencies=[Depends(rate_limit("auth_login", max_requests=30, window_seconds=60))],
)
async def login_user(
    payload: UserLogin,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Authenticate with username/email and password."""
    service = AuthService(db)
    return await service.login(payload)


@router.post(
    "/google",
    response_model=TokenResponse,
    summary="Sign in with verified Google OAuth ID token",
    dependencies=[Depends(rate_limit("auth_google", max_requests=30, window_seconds=60))],
)
async def login_google(
    payload: GoogleOAuthLoginRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Verify Google ID token and issue DepTrace session tokens."""
    service = AuthService(db)
    return await service.login_with_google(payload.id_token)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate refresh token for a new access & refresh pair",
)
async def refresh_token(
    payload: RefreshTokenRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> TokenResponse:
    """Validate and rotate refresh token, revoking the token family on reuse."""
    service = AuthService(db)
    return await service.refresh_tokens(payload.refresh_token)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke refresh token family on logout",
)
async def logout_user(
    payload: RefreshTokenRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> None:
    """Revoke refresh token family so tokens cannot be reused."""
    service = AuthService(db)
    await service.revoke_refresh_family(payload.refresh_token)


@router.post(
    "/step-up",
    response_model=StepUpResponse,
    summary="Re-authenticate to obtain a short-lived step-up token",
    dependencies=[Depends(rate_limit("auth_step_up", max_requests=15, window_seconds=60))],
)
async def step_up_auth(
    payload: StepUpRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> StepUpResponse:
    """Verify current password (or fresh Google ID token) before privileged changes."""
    service = AuthService(db)
    audit = AuditService(db)
    ip = request.client.host if request.client else None
    try:
        res = await service.issue_step_up_token(
            current_user,
            current_password=payload.current_password,
            google_id_token=payload.google_id_token,
        )
        await audit.log_event(
            action="step_up_auth",
            target_type="user",
            target_id=str(current_user.id),
            actor_user_id=current_user.id,
            actor_username=current_user.username,
            status="success",
            ip_address=ip,
        )
        return res
    except HTTPException as exc:
        await audit.log_event(
            action="step_up_auth",
            target_type="user",
            target_id=str(current_user.id),
            actor_user_id=current_user.id,
            actor_username=current_user.username,
            status="denied",
            details={"reason": exc.detail},
            ip_address=ip,
        )
        raise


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
    summary="Inspect current caller role and DB-backed RBAC permissions",
)
async def get_permissions(
    current_user: Annotated[User | None, Depends(get_optional_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> RolePermissionsResponse:
    """Return the active role, DB-enforced permissions, and full RBAC matrix."""
    role = current_user.role if current_user else "guest"
    perms = (
        await get_db_permissions_for_role(db, role)
        if current_user
        else ROLE_PERMISSIONS["guest"]
    )
    return RolePermissionsResponse(
        authenticated=current_user is not None,
        username=current_user.username if current_user else None,
        role=role,
        permissions=perms,
        role_matrix=ROLE_PERMISSIONS,
    )


@router.get(
    "/users",
    response_model=list[UserOut],
    summary="List all user accounts (requires user:manage)",
)
async def list_users(
    db: Annotated[AsyncSession, Depends(get_db)],
    _actor: Annotated[User, Depends(require_permission("user:manage"))],
    limit: int = 50,
    offset: int = 0,
) -> list[UserOut]:
    """Retrieve all registered users."""
    repo = UserRepository(db)
    users = await repo.list_users(limit=limit, offset=offset)
    return [UserOut.model_validate(u) for u in users]


@router.patch(
    "/users/{user_id}/role",
    response_model=UserOut,
    summary="Assign RBAC role with step-up auth and boundary checks",
    dependencies=[Depends(rate_limit("role_assign", max_requests=20, window_seconds=60))],
)
async def update_user_role(
    user_id: UUID,
    payload: UserRoleUpdate,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    actor: Annotated[User, Depends(require_permission("role:assign"))],
    x_step_up_token: str | None = Header(default=None, alias="X-Step-Up-Token"),
) -> UserOut:
    """Assign a role with step-up verification, escalation guards, and audit logging."""
    audit = AuditService(db)
    ip = request.client.host if request.client else None

    # 1. Step-up authentication check (X-Step-Up-Token OR current_password for local accounts)
    step_up_ok = False
    if x_step_up_token:
        step_up_ok = await verify_step_up_header(actor, x_step_up_token)
    elif actor.auth_provider == "local" and payload.current_password:
        if verify_password(payload.current_password, actor.hashed_password):
            step_up_ok = True
        else:
            await audit.log_event(
                action="role_assign",
                target_type="user",
                target_id=str(user_id),
                actor_user_id=actor.id,
                actor_username=actor.username,
                status="denied",
                details={"reason": "invalid_step_up_password"},
                ip_address=ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid current password for step-up authentication",
            )

    if not step_up_ok:
        await audit.log_event(
            action="role_assign",
            target_type="user",
            target_id=str(user_id),
            actor_user_id=actor.id,
            actor_username=actor.username,
            status="denied",
            details={"reason": "missing_step_up_authentication"},
            ip_address=ip,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Step-up authentication required for role changes (provide X-Step-Up-Token or current_password)",
        )

    repo = UserRepository(db)
    target_user = await repo.get_by_id(user_id)
    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # 2. Enforce admin vs super_admin permission boundary before self-edit check
    actor_perms = await get_db_permissions_for_role(db, actor.role)
    involves_privileged_role = payload.role in ("admin", "super_admin") or target_user.role in (
        "admin",
        "super_admin",
    )
    if involves_privileged_role and "role:assign_admin" not in actor_perms:
        await audit.log_event(
            action="role_assign",
            target_type="user",
            target_id=str(target_user.id),
            actor_user_id=actor.id,
            actor_username=actor.username,
            status="denied",
            details={
                "target_username": target_user.username,
                "from_role": target_user.role,
                "requested_role": payload.role,
                "reason": "requires_role:assign_admin",
            },
            ip_address=ip,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can grant or revoke 'admin' or 'super_admin' roles",
        )

    # 3. Prevent self-modification / self-escalation
    if target_user.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Users cannot modify their own role",
        )

    old_role = target_user.role
    target_user.role = payload.role
    await db.flush()
    await db.refresh(target_user)

    await audit.log_event(
        action="role_assign",
        target_type="user",
        target_id=str(target_user.id),
        actor_user_id=actor.id,
        actor_username=actor.username,
        status="success",
        details={
            "target_username": target_user.username,
            "old_role": old_role,
            "new_role": payload.role,
        },
        ip_address=ip,
    )
    return UserOut.model_validate(target_user)


@router.patch(
    "/users/{user_id}/status",
    response_model=UserOut,
    summary="Activate or deactivate a user account (requires user:manage)",
)
async def update_user_status(
    user_id: UUID,
    payload: UserStatusUpdate,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    actor: Annotated[User, Depends(require_permission("user:manage"))],
) -> UserOut:
    """Enable or disable a user account with audit logging."""
    repo = UserRepository(db)
    audit = AuditService(db)
    ip = request.client.host if request.client else None

    user = await repo.get_by_id(user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == actor.id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account",
        )
    if user.role == "super_admin" and actor.role != "super_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can change a Super Admin account's status",
        )

    old_status = user.is_active
    user.is_active = payload.is_active
    await db.flush()
    await db.refresh(user)

    await audit.log_event(
        action="user_status_change",
        target_type="user",
        target_id=str(user.id),
        actor_user_id=actor.id,
        actor_username=actor.username,
        status="success",
        details={"target_username": user.username, "old_active": old_status, "new_active": payload.is_active},
        ip_address=ip,
    )
    return UserOut.model_validate(user)
