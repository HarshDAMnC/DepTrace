"""API v1 router aggregating all sub-routers."""

from fastapi import APIRouter

from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.graph import router as graph_router
from app.api.v1.ingestion import router as ingestion_router
from app.api.v1.packages import router as packages_router
from app.api.v1.projects import router as projects_router
from app.api.v1.vulnerabilities import router as vulnerabilities_router

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth_router)
api_router.include_router(packages_router)
api_router.include_router(ingestion_router)
api_router.include_router(graph_router)
api_router.include_router(projects_router)
api_router.include_router(vulnerabilities_router)
api_router.include_router(admin_router)
