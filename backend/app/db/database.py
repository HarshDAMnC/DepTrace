"""Async SQLAlchemy engine and session management."""

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings

# Module-level singletons — initialised lazily by the helpers below.
_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_async_engine(url: str | None = None) -> AsyncEngine:
    """Return the async engine, creating it on first call.

    Parameters
    ----------
    url:
        Database URL.  Defaults to ``settings.DATABASE_URL``.
    """
    global _engine
    if _engine is None:
        if url is None:
            url = get_settings().DATABASE_URL
        _engine = create_async_engine(
            url,
            pool_size=20,
            max_overflow=10,
            pool_pre_ping=True,
        )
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
    """Initialise the database engine and session factory.

    Call this during application startup (e.g. in a FastAPI lifespan).
    """
    engine = get_async_engine()
    get_session_factory(engine)


async def close_db() -> None:
    """Dispose of the engine and release connection-pool resources.

    Call this during application shutdown.
    """
    global _engine
    if _engine is not None:
        await _engine.dispose()
        _engine = None


def reset_db() -> None:
    """Reset module-level singletons.

    Intended for use in test fixtures so each test can start with a
    fresh engine / session factory.
    """
    global _engine, _session_factory
    _engine = None
    _session_factory = None
