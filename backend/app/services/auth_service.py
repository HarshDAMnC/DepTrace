"""Authentication and user management business logic."""

from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.db.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.user import TokenResponse, UserCreate, UserLogin, UserOut


class AuthService:
    """Handles user onboarding, authentication, and token refreshing."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.user_repo = UserRepository(db)

    async def register(self, payload: UserCreate) -> TokenResponse:
        """Register a new user, ensuring unique email/username and safe default role."""
        if payload.role != "user":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Public registration only permits the 'user' role. Contact an admin for role elevation.",
            )

        existing_email = await self.user_repo.get_by_email(payload.email)
        if existing_email:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email is already registered",
            )

        existing_user = await self.user_repo.get_by_username(payload.username)
        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username is already taken",
            )

        hashed = hash_password(payload.password)
        user = await self.user_repo.create_user(
            email=payload.email,
            username=payload.username,
            hashed_password=hashed,
            role=payload.role,
        )

        user_claims = {"sub": str(user.id), "username": user.username, "role": user.role}
        access_token = create_access_token(user_claims)
        refresh_token = create_refresh_token(user_claims)

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=UserOut.model_validate(user),
        )

    async def login(self, payload: UserLogin) -> TokenResponse:
        """Authenticate user by username/email and password."""
        user = await self.user_repo.get_by_identifier(payload.username_or_email)
        if not user or not verify_password(payload.password, user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is disabled",
            )

        user_claims = {"sub": str(user.id), "username": user.username, "role": user.role}
        access_token = create_access_token(user_claims)
        refresh_token = create_refresh_token(user_claims)

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=UserOut.model_validate(user),
        )

    async def refresh_tokens(self, refresh_token_str: str) -> TokenResponse:
        """Validate refresh token and issue a fresh token pair."""
        try:
            payload = decode_access_token(refresh_token_str)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
            ) from exc

        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Supplied token is not a refresh token",
            )

        user_id_str = payload.get("sub")
        if not user_id_str:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload",
            )

        user = await self.user_repo.get_by_id(UUID(user_id_str))
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found or inactive",
            )

        user_claims = {"sub": str(user.id), "username": user.username, "role": user.role}
        access_token = create_access_token(user_claims)
        refresh_token = create_refresh_token(user_claims)

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=UserOut.model_validate(user),
        )
