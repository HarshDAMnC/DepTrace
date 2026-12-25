"""Async SQLAlchemy engine and session management."""

from collections.abc import AsyncGenerator
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import get_settings

# Module-level singletons — initialised lazily by the helpers below.
_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _prepare_async_url_and_kwargs(url: str, is_serverless: bool) -> tuple[str, dict[str, Any]]:
    """Adapt PostgreSQL SSL query flags for asyncpg and configure serverless pooling."""
    kwargs: dict[str, Any] = {"pool_pre_ping": True}
    clean_url = url

    if url.startswith("postgresql+asyncpg://"):
        parsed = urlparse(url)
        query = parse_qs(parsed.query, keep_blank_values=True)
        connect_args: dict[str, Any] = {}

        sslmode_vals = query.pop("sslmode", [])
        query.pop("channel_binding", None)
        if any(v.lower() in ("require", "verify-ca", "verify-full") for v in sslmode_vals):
            connect_args["ssl"] = "require"

        if connect_args:
            kwargs["connect_args"] = connect_args

        new_query = urlencode([(k, v) for k, vals in query.items() for v in vals])
        clean_url = urlunparse(parsed._replace(query=new_query))

        if is_serverless:
            kwargs["poolclass"] = NullPool
        else:
            kwargs["pool_size"] = 20
            kwargs["max_overflow"] = 10
    elif is_serverless and not url.startswith("sqlite"):
        kwargs["poolclass"] = NullPool

    return clean_url, kwargs


def get_async_engine(url: str | None = None) -> AsyncEngine:
    """Return the async engine, creating it on first call."""
    global _engine
    if _engine is None:
        settings = get_settings()
        if url is None:
            url = settings.async_database_url()
        clean_url, engine_kwargs = _prepare_async_url_and_kwargs(
            url, is_serverless=settings.is_serverless
        )
        _engine = create_async_engine(clean_url, **engine_kwargs)
    return _engine


def get_session_factory(
    engine: AsyncEngine | None = None,
) -> async_sessionmaker[AsyncSession]:
    """Return the session factory, creating it on first call."""
    global _session_factory
    if _session_factory is None:
        if engine is None:
            engine = get_async_engine()
        _session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield an async session, committing on success or rolling back on error."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def init_db() -> None:
    """Initialise the database engine and session factory."""
    engine = get_async_engine()
    get_session_factory(engine)


async def close_db() -> None:
    """Dispose of the engine and release connection-pool resources."""
    global _engine
    if _engine is not None:
        await _engine.dispose()
        _engine = None


def reset_db() -> None:
    """Reset module-level singletons."""
    global _engine, _session_factory
    _engine = None
    _session_factory = None
