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
from app.repositories.user_repository import UserRepository
from app.schemas.user import TokenResponse, UserCreate, UserLogin, UserOut


class AuthService:
    """Handles account registration, authentication, and token refreshing."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.user_repo = UserRepository(db)

    async def register(self, payload: UserCreate) -> TokenResponse:
        """Register a least-privileged user; privileged roles are provisioned by admins."""
        if await self.user_repo.get_by_email(payload.email):
            raise HTTPException(status_code=409, detail="Email is already registered")
        if await self.user_repo.get_by_username(payload.username):
            raise HTTPException(status_code=409, detail="Username is already taken")
        user = await self.user_repo.create_user(
            email=payload.email,
            username=payload.username,
            hashed_password=hash_password(payload.password),
            role="user",
        )
        return self._tokens_for(user)

    def _tokens_for(self, user) -> TokenResponse:
        claims = {"sub": str(user.id), "username": user.username, "role": user.role}
        return TokenResponse(
            access_token=create_access_token(claims),
            refresh_token=create_refresh_token(claims),
            user=UserOut.model_validate(user),
        )

    async def login(self, payload: UserLogin) -> TokenResponse:
        """Authenticate by username/email and return a token pair."""
        user = await self.user_repo.get_by_identifier(payload.username_or_email)
        if not user or not verify_password(payload.password, user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not user.is_active:
            raise HTTPException(status_code=403, detail="Account is disabled")
        return self._tokens_for(user)

    async def refresh_tokens(self, refresh_token_str: str) -> TokenResponse:
        """Validate a refresh token and issue a new token pair."""
        try:
            payload = decode_access_token(refresh_token_str)
            if payload.get("type") != "refresh":
                raise ValueError("Not a refresh token")
            user_id = UUID(payload["sub"])
        except Exception as exc:
            raise HTTPException(
                status_code=401, detail="Invalid or expired refresh token"
            ) from exc
        user = await self.user_repo.get_by_id(user_id)
        if not user or not user.is_active:
            raise HTTPException(status_code=401, detail="User not found or inactive")
        return self._tokens_for(user)
