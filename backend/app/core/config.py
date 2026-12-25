"""Application settings loaded from environment variables."""

import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

WEAK_SECRET_VALUES = {
    "dev-secret-key-change-in-production",
    "change-me-to-a-random-secret-key",
    "production-super-secret-key-change-in-env",
    "secret",
    "changeme",
}

DEFAULT_LOCAL_DB_ASYNC = "postgresql+asyncpg://postgres:postgres@localhost:5432/deptrace"
DEFAULT_LOCAL_DB_SYNC = "postgresql+psycopg2://postgres:postgres@localhost:5432/deptrace"


def _normalize_db_scheme(url: str, target_driver: str) -> str:
    """Normalize postgres:// or postgresql:// URLs to postgresql+<driver>://."""
    if url.startswith("postgres://"):
        return f"postgresql+{target_driver}://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return f"postgresql+{target_driver}://" + url[len("postgresql://") :]
    if target_driver == "psycopg2" and url.startswith("postgresql+asyncpg://"):
        return "postgresql+psycopg2://" + url[len("postgresql+asyncpg://") :]
    if target_driver == "asyncpg" and url.startswith("postgresql+psycopg2://"):
        return "postgresql+asyncpg://" + url[len("postgresql+psycopg2://") :]
    return url


class Settings(BaseSettings):
    """Application configuration loaded from environment variables and/or `.env`."""

    # Environment
    ENVIRONMENT: str = "development"  # development | test | production
    APP_NAME: str = "DepTrace"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = DEFAULT_LOCAL_DB_ASYNC
    DATABASE_URL_SYNC: str = DEFAULT_LOCAL_DB_SYNC

    # Security & JWT
    SECRET_KEY: str = "dev-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    STEP_UP_TOKEN_EXPIRE_MINUTES: int = 5
    CORS_ORIGINS: str = "http://localhost:8000,http://127.0.0.1:8000"

    # Optional Google OAuth ID-token validation
    GOOGLE_CLIENT_ID: str | None = None

    # Optional Super Admin bootstrap credentials (env-only)
    SUPER_ADMIN_USERNAME: str | None = None
    SUPER_ADMIN_EMAIL: str | None = None
    SUPER_ADMIN_PASSWORD: str | None = None

    # PyPI & Ingestion
    PYPI_BASE_URL: str = "https://pypi.org/pypi"
    INGESTION_CONCURRENCY: int = 5
    INGESTION_TIMEOUT: int = 30
    INGESTION_EXECUTION_MODE: str = "auto"  # auto | worker | inline

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_CACHE_TTL_SECONDS: int = 300

    # OSV Vulnerability Database
    OSV_BASE_URL: str = "https://api.osv.dev/v1"

    # Optional AI Explanation Layer
    AI_PROVIDER: str | None = None  # openai | gemini | openai_compatible
    AI_API_KEY: str | None = None
    AI_MODEL: str = "gpt-4o-mini"
    AI_BASE_URL: str | None = None
    AI_TIMEOUT_SECONDS: float = 20.0

    # Rate Limiting
    RATE_LIMIT_ENABLED: bool = True

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def is_serverless(self) -> bool:
        return os.getenv("VERCEL") == "1"

    def effective_ingestion_mode(self) -> str:
        mode = (self.INGESTION_EXECUTION_MODE or "auto").strip().lower()
        if mode in ("worker", "inline"):
            return mode
        return "inline" if self.is_serverless else "worker"

    def async_database_url(self) -> str:
        raw = self.DATABASE_URL
        if raw == DEFAULT_LOCAL_DB_ASYNC and os.getenv("POSTGRES_URL"):
            raw = os.environ["POSTGRES_URL"]
        return _normalize_db_scheme(raw, "asyncpg")

    def sync_database_url(self) -> str:
        if self.DATABASE_URL_SYNC and self.DATABASE_URL_SYNC != DEFAULT_LOCAL_DB_SYNC:
            return _normalize_db_scheme(self.DATABASE_URL_SYNC, "psycopg2")
        return _normalize_db_scheme(self.async_database_url(), "psycopg2")

    def cors_origin_list(self) -> list[str]:
        origins = [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]
        for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
            host = os.getenv(env_key, "").strip()
            if host:
                origin = host if host.startswith(("http://", "https://")) else f"https://{host}"
                if origin not in origins:
                    origins.append(origin)
        return origins

    def validate_production_security(self) -> None:
        """Refuse to start in production with missing/weak secrets or wildcard CORS."""
        if self.ENVIRONMENT.lower() != "production":
            return
        if not self.SECRET_KEY or self.SECRET_KEY in WEAK_SECRET_VALUES or len(self.SECRET_KEY) < 32:
            raise RuntimeError(
                "Production startup aborted: SECRET_KEY must be set to a strong random value (>=32 chars)."
            )
        if "*" in self.cors_origin_list():
            raise RuntimeError(
                "Production startup aborted: wildcard '*' CORS origin is forbidden when credentials are enabled."
            )


@lru_cache
def get_settings() -> Settings:
    """Return a cached ``Settings`` instance."""
    return Settings()
