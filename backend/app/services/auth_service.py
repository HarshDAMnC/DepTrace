"""Authentication, refresh-token rotation, Google ID-token verification, and step-up auth."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    create_refresh_token,
    create_step_up_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.db.models.governance import RefreshToken
from app.db.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.user import (
    StepUpResponse,
    TokenResponse,
    UserCreate,
    UserLogin,
    UserOut,
)


class AuthService:
    """Handles user onboarding, JWT rotation/revocation, OAuth verification, and step-up auth."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.user_repo = UserRepository(db)

    async def _issue_tokens(
        self, user: User, family_id: str | None = None
    ) -> TokenResponse:
        claims = {"sub": str(user.id), "username": user.username, "role": user.role}
        access_token = create_access_token(claims)
        refresh_token, jti, fam, expires_at = create_refresh_token(
            claims, family_id=family_id
        )
        self.db.add(
            RefreshToken(
                user_id=user.id,
                jti=jti,
                family_id=fam,
                revoked=False,
                expires_at=expires_at,
            )
        )
        await self.db.flush()
        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            user=UserOut.model_validate(user),
        )

    async def register(self, payload: UserCreate) -> TokenResponse:
        """Register a standard 'user' account. Self-registration for privileged roles is blocked."""
        if payload.role != "user":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Public registration only permits the 'user' role.",
            )

        if await self.user_repo.get_by_email(payload.email):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email is already registered",
            )

        if await self.user_repo.get_by_username(payload.username):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username is already taken",
            )

        hashed = hash_password(payload.password)
        user = await self.user_repo.create_user(
            email=payload.email,
            username=payload.username,
            hashed_password=hashed,
            role="user",
        )
        return await self._issue_tokens(user)

    async def login(self, payload: UserLogin) -> TokenResponse:
        """Authenticate local user by username/email and password."""
        user = await self.user_repo.get_by_identifier(payload.username_or_email)
        if not user or user.auth_provider != "local" or not verify_password(
            payload.password, user.hashed_password
        ):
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

        return await self._issue_tokens(user)

    async def verify_google_id_token(self, id_token: str) -> dict:
        """Verify a Google ID token via Google's tokeninfo endpoint when configured."""
        settings = get_settings()
        if not settings.GOOGLE_CLIENT_ID:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Google OAuth is not configured on this server (GOOGLE_CLIENT_ID missing)",
            )
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    "https://oauth2.googleapis.com/tokeninfo",
                    params={"id_token": id_token},
                )
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Google ID token",
                )
            info = resp.json()
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Failed to verify Google ID token",
            ) from exc

        if info.get("aud") != settings.GOOGLE_CLIENT_ID or info.get("email_verified") not in (True, "true"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Google ID token audience or email verification failed",
            )
        return info

    async def login_with_google(self, id_token: str) -> TokenResponse:
        """Sign in or provision a default 'user' account via verified Google ID token."""
        info = await self.verify_google_id_token(id_token)
        email = str(info["email"]).lower().strip()
        sub = str(info["sub"])

        user = await self.user_repo.get_by_email(email)
        if not user:
            base_uname = email.split("@")[0][:40]
            candidate = base_uname
            suffix = 1
            while await self.user_repo.get_by_username(candidate):
                candidate = f"{base_uname}{suffix}"
                suffix += 1
            user = User(
                email=email,
                username=candidate,
                hashed_password="!google-oauth-only",
                role="user",
                auth_provider="google",
                google_sub=sub,
                is_active=True,
            )
            self.db.add(user)
            await self.db.flush()
            await self.db.refresh(user)
        elif not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is disabled",
            )
        return await self._issue_tokens(user)

    async def refresh_tokens(self, refresh_token_str: str) -> TokenResponse:
        """Rotate refresh token cleanly and revoke the entire token family on reuse."""
        payload = decode_access_token(refresh_token_str, expected_type="refresh")
        user_id_str = payload.get("sub")
        jti = payload.get("jti")
        family_id = payload.get("family_id")
        if not user_id_str or not jti or not family_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token payload",
            )

        token_row = (
            await self.db.execute(select(RefreshToken).where(RefreshToken.jti == jti))
        ).scalar_one_or_none()
        if not token_row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token not recognized",
            )

        if token_row.revoked:
            # Refresh-token reuse detected -> revoke entire family and commit before raising 401
            # so get_db()'s exception rollback does not undo the security revocation.
            await self.db.execute(
                update(RefreshToken)
                .where(RefreshToken.family_id == token_row.family_id)
                .values(revoked=True)
            )
            await self.db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token reuse detected; session family revoked",
            )

        exp = token_row.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            token_row.revoked = True
            await self.db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token expired",
            )

        user = await self.user_repo.get_by_id(UUID(user_id_str))
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found or inactive",
            )

        # Rotate: mark old token revoked and mint successor in same family
        claims = {"sub": str(user.id), "username": user.username, "role": user.role}
        access_token = create_access_token(claims)
        new_refresh, new_jti, fam, new_exp = create_refresh_token(
            claims, family_id=token_row.family_id
        )
        token_row.revoked = True
        token_row.replaced_by_jti = new_jti
        self.db.add(
            RefreshToken(
                user_id=user.id,
                jti=new_jti,
                family_id=fam,
                revoked=False,
                expires_at=new_exp,
            )
        )
        await self.db.flush()

        return TokenResponse(
            access_token=access_token,
            refresh_token=new_refresh,
            user=UserOut.model_validate(user),
        )

    async def revoke_refresh_family(self, refresh_token_str: str) -> None:
        payload = decode_access_token(refresh_token_str, expected_type="refresh")
        family_id = payload.get("family_id")
        if family_id:
            await self.db.execute(
                update(RefreshToken)
                .where(RefreshToken.family_id == family_id)
                .values(revoked=True)
            )
            await self.db.flush()

    async def issue_step_up_token(
        self,
        actor: User,
        current_password: str | None = None,
        google_id_token: str | None = None,
    ) -> StepUpResponse:
        """Verify fresh re-authentication before granting a short-lived step-up token."""
        if actor.auth_provider == "google":
            if not google_id_token:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Fresh Google ID token required for OAuth account step-up authentication",
                )
            info = await self.verify_google_id_token(google_id_token)
            if str(info.get("sub")) != actor.google_sub and str(info.get("email", "")).lower() != actor.email.lower():
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Google re-authentication account does not match signed-in user",
                )
        else:
            if not current_password or not verify_password(
                current_password, actor.hashed_password
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid current password for step-up authentication",
                )

        token, expires_at = create_step_up_token(str(actor.id))
        return StepUpResponse(step_up_token=token, expires_at=expires_at)


async def bootstrap_super_admin(db: AsyncSession) -> User | None:
    """Securely provision initial Super Admin only from explicit environment variables."""
    settings = get_settings()
    if not (settings.SUPER_ADMIN_USERNAME and settings.SUPER_ADMIN_EMAIL and settings.SUPER_ADMIN_PASSWORD):
        return None
    repo = UserRepository(db)
    existing = await repo.get_by_username(settings.SUPER_ADMIN_USERNAME)
    if existing:
        if existing.role != "super_admin":
            existing.role = "super_admin"
            await db.flush()
        return existing
    return await repo.create_user(
        email=settings.SUPER_ADMIN_EMAIL,
        username=settings.SUPER_ADMIN_USERNAME,
        hashed_password=hash_password(settings.SUPER_ADMIN_PASSWORD),
        role="super_admin",
    )
