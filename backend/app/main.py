"""Serve the dashboard with the dependency graph client enabled."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging_config import setup_logging
from app.db.database import close_db, init_db
from app.redis.client import cache_manager

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize shared database and cache resources for the process."""
    setup_logging()
    logger.info("Starting DepTrace application...")
    await init_db()
    logger.info("Database initialized successfully")
    await cache_manager.init()
    logger.info("DepTrace platform is running at: http://localhost:8000")
    logger.info("API documentation available at: http://localhost:8000/docs")
    yield
    logger.info("Shutting down DepTrace application...")
    await cache_manager.close()
    await close_db()
    logger.info("Database connections and cache manager closed")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        description="Dependency Intelligence & Software Supply-Chain Blast Radius Analyzer",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    app.include_router(api_router)

    @app.get("/health", tags=["health"])
    async def health_check():
        return {
            "status": "healthy",
            "service": settings.APP_NAME,
            "version": "0.1.0",
            "cache_connected": cache_manager._is_connected,
        }

    @app.get("/", include_in_schema=False)
    async def root_dashboard():
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            html = index_file.read_text(encoding="utf-8")
            client_script = '<script src="/static/topology.js"></script>'
            if client_script not in html:
                html = html.replace("</body>", f"{client_script}</body>")
            return HTMLResponse(html)
        return {
            "message": "DepTrace API is running. Visit /docs for OpenAPI documentation.",
            "docs": "/docs",
        }

    return app


app = create_app()
