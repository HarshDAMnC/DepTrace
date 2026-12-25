"""DepTrace — Dependency Intelligence & Blast Radius Analyzer."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging_config import setup_logging
from app.core.rbac import ensure_rbac_seeded
from app.db.database import close_db, get_session_factory, init_db
from app.redis.client import cache_manager
from app.services.auth_service import bootstrap_super_admin

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"


_BOOTSTRAPPED = False


async def _bootstrap_once() -> None:
    """Idempotently initialize DB, RBAC roles, Super Admin, and Redis (serverless-safe)."""
    global _BOOTSTRAPPED
    if _BOOTSTRAPPED:
        return
    setup_logging()
    settings = get_settings()
    settings.validate_production_security()

    await init_db()
    factory = get_session_factory()
    async with factory() as db:
        try:
            await ensure_rbac_seeded(db)
            await bootstrap_super_admin(db)
            await db.commit()
        except Exception as exc:
            await db.rollback()
            logger.warning("Startup RBAC/bootstrap check skipped: %s", exc)

    await cache_manager.init()
    _BOOTSTRAPPED = True


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: validate security, init DB & RBAC, init Redis."""
    logger.info("Starting DepTrace application...")
    await _bootstrap_once()
    logger.info("DepTrace platform ready")
    yield
    logger.info("Shutting down DepTrace application...")
    await cache_manager.close()
    await close_db()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()
    settings.validate_production_security()

    app = FastAPI(
        title=settings.APP_NAME,
        description="Version-Aware Dependency Intelligence & Software Supply-Chain Blast Radius Analyzer",
        version="0.2.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    allowed_origins = settings.cors_origin_list()
    allow_creds = "*" not in allowed_origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=allow_creds,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Step-Up-Token"],
    )

    @app.middleware("http")
    async def ensure_serverless_bootstrap(request, call_next):
        if not _BOOTSTRAPPED and settings.is_serverless:
            await _bootstrap_once()
        return await call_next(request)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    app.include_router(api_router)

    @app.get("/health", tags=["health"])
    async def health_check():
        cache_stats = await cache_manager.get_stats()
        return {
            "status": "healthy",
            "service": settings.APP_NAME,
            "version": "0.2.0",
            "environment": settings.ENVIRONMENT,
            "cache_connected": cache_manager._is_connected,
            "cache_stats": cache_stats,
        }

    @app.get("/", include_in_schema=False)
    async def root_dashboard():
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return {
            "message": "DepTrace API is running. Visit /docs for OpenAPI documentation.",
            "docs": "/docs",
        }

    return app


app = create_app()
