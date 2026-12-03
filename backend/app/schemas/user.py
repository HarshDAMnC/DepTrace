"""User and Authentication schemas."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserCreate(BaseModel):
    """Schema for registering a new user."""

    email: EmailStr
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="user", pattern="^(user|admin|analyst)$")


class UserLogin(BaseModel):
    """Schema for user login credentials."""

    username_or_email: str
    password: str


class UserOut(BaseModel):
    """Public user profile schema."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr
    username: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT response with access and refresh tokens."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserOut


class RefreshTokenRequest(BaseModel):
    """Request payload to exchange a refresh token for a new access token."""

    refresh_token: str


class UserRoleUpdate(BaseModel):
    """Admin request to update a user's RBAC role."""

    role: str = Field(..., pattern="^(user|analyst|admin)$")


class UserStatusUpdate(BaseModel):
    """Admin request to activate or deactivate a user account."""

    is_active: bool


class RolePermissionsResponse(BaseModel):
    """Summary of the current caller's role and allowed permissions."""

    authenticated: bool
    username: str | None = None
    role: str
    permissions: list[str]
    role_matrix: dict[str, list[str]]
