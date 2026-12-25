"""User, Authentication, Step-Up, and Audit schemas."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserCreate(BaseModel):
    """Schema for registering a new user. Privileged roles are forbidden here."""

    email: EmailStr
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="user", pattern="^(user|analyst|admin|super_admin)$")


class UserLogin(BaseModel):
    """Schema for user login credentials."""

    username_or_email: str
    password: str


class GoogleOAuthLoginRequest(BaseModel):
    """Request payload for Google ID-token sign-in."""

    id_token: str = Field(..., min_length=10)


class StepUpRequest(BaseModel):
    """Re-authentication request to obtain a short-lived step-up token."""

    current_password: str | None = None
    google_id_token: str | None = None


class StepUpResponse(BaseModel):
    """Short-lived step-up token returned upon re-authentication."""

    step_up_token: str
    expires_at: datetime
    token_type: str = "step_up"


class UserOut(BaseModel):
    """Public user profile schema."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr
    username: str
    role: str
    auth_provider: str = "local"
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT response with access and rotated refresh tokens."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserOut


class RefreshTokenRequest(BaseModel):
    """Request payload to exchange a refresh token for a rotated token pair."""

    refresh_token: str


class UserRoleUpdate(BaseModel):
    """Admin/Super-Admin request to update a user's RBAC role with step-up verification."""

    role: str = Field(..., pattern="^(user|analyst|admin|super_admin)$")
    current_password: str | None = None


class UserStatusUpdate(BaseModel):
    """Admin request to activate or deactivate a user account."""

    is_active: bool


class RolePermissionsResponse(BaseModel):
    """Summary of the current caller's role and allowed granular permissions."""

    authenticated: bool
    username: str | None = None
    role: str
    permissions: list[str]
    role_matrix: dict[str, list[str]]


class AuditLogOut(BaseModel):
    """Audit trail entry schema."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    actor_user_id: UUID | None = None
    actor_username: str | None = None
    action: str
    target_type: str
    target_id: str | None = None
    status: str
    details: dict[str, Any] | None = None
    ip_address: str | None = None
    created_at: datetime
