"""Project upload, manifest/lockfile analysis, version-aware graph, and AI remediation endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_db, require_permission
from app.db.models.user import User
from app.redis.client import cache_manager
from app.repositories.project_repository import ProjectRepository
from app.schemas.ai_report import AIProjectReport
from app.schemas.project import (
    AnalyzeTextRequest,
    ProjectDetailResponse,
    ProjectGraphResponse,
    ProjectOut,
)
from app.services.ai_analysis_service import AIAnalysisService
from app.services.project_service import ProjectService

router = APIRouter(prefix="/projects", tags=["projects"])


def _assert_project_owner(project, current_user: User) -> None:
    """Enforce strict project ownership isolation (even analysts/admins cannot read private projects unless owned)."""
    if project.owner_id != current_user.id and current_user.role != "super_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this project",
        )


@router.post(
    "/analyze-text",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze manifest (and optional lockfile) content directly from text",
)
async def analyze_manifest_text(
    payload: AnalyzeTextRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:create"))],
    _analysis_perm: Annotated[User, Depends(require_permission("analysis:run"))],
) -> ProjectDetailResponse:
    """Analyze a project's dependency manifest and optional lockfile."""
    service = ProjectService(db)
    return await service.analyze_project(
        name=payload.project_name,
        filename=payload.manifest_filename,
        content=payload.manifest_content,
        ecosystem=payload.ecosystem,
        owner_id=current_user.id,
        lockfile_filename=payload.lockfile_filename,
        lockfile_content=payload.lockfile_content,
    )


@router.post(
    "/upload",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and analyze manifest file (plus optional lockfile)",
)
async def upload_manifest_file(
    file: UploadFile = File(...),
    lockfile: UploadFile | None = File(default=None),
    project_name: str = Form(default="Uploaded Project"),
    ecosystem: str = Form(default="pypi"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission("project:create")),
    _analysis_perm: User = Depends(require_permission("analysis:run")),
) -> ProjectDetailResponse:
    """Upload a manifest (requirements.txt, pyproject.toml, package.json) and optional lockfile."""
    try:
        raw_bytes = await file.read()
        if len(raw_bytes) > 2 * 1024 * 1024:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Uploaded manifest exceeds 2MB size limit",
            )
        content = raw_bytes.decode("utf-8")
        lock_content: str | None = None
        lock_name: str | None = None
        if lockfile is not None:
            lock_bytes = await lockfile.read()
            if len(lock_bytes) > 5 * 1024 * 1024:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Uploaded lockfile exceeds 5MB size limit",
                )
            lock_content = lock_bytes.decode("utf-8")
            lock_name = lockfile.filename
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded files must be UTF-8 encoded text",
        )

    service = ProjectService(db)
    return await service.analyze_project(
        name=project_name,
        filename=file.filename or "requirements.txt",
        content=content,
        ecosystem=ecosystem,
        owner_id=current_user.id,
        lockfile_filename=lock_name,
        lockfile_content=lock_content,
    )


@router.get(
    "",
    response_model=list[ProjectOut],
    summary="List caller's own analyzed projects",
)
async def list_projects(
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:read_own"))],
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[ProjectOut]:
    """List analyzed projects owned by the authenticated caller."""
    repo = ProjectRepository(db)
    projects = await repo.list_projects(
        owner_id=current_user.id, limit=limit, offset=offset
    )
    return [ProjectOut.model_validate(p) for p in projects]


@router.get(
    "/summary",
    summary="Get real aggregated dashboard metrics for caller's projects",
)
async def get_projects_summary(
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:read_own"))],
) -> dict:
    """Return real summary metrics computed from caller's analyzed projects."""
    repo = ProjectRepository(db)
    projects = await repo.list_projects(owner_id=current_user.id, limit=200, offset=0)
    total = len(projects)
    avg_health = round(sum(p.health_score for p in projects) / total, 1) if total else 0.0
    total_vulns = sum(p.vulnerabilities_count for p in projects)
    total_unresolved = sum(
        (p.broken_dependencies_count + p.unresolved_dependencies_count) for p in projects
    )
    return {
        "projects_analyzed": total,
        "average_health_score": avg_health,
        "total_vulnerabilities": total_vulns,
        "total_unresolved_issues": total_unresolved,
        "recent_projects": [ProjectOut.model_validate(p).model_dump() for p in projects[:5]],
    }


@router.get(
    "/{project_id}",
    response_model=ProjectDetailResponse,
    summary="Get project analysis detail",
)
async def get_project_detail(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:read_own"))],
) -> ProjectDetailResponse:
    """Retrieve full version-aware analysis report for an owned project."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {project_id} not found",
        )
    _assert_project_owner(project, current_user)
    return ProjectDetailResponse.model_validate(project)


@router.get(
    "/{project_id}/graph",
    response_model=ProjectGraphResponse,
    summary="Get interactive version-aware graph data for project",
)
async def get_project_graph(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:read_own"))],
) -> ProjectGraphResponse:
    """Return version-aware nodes and edges for the owned project's dependency graph."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {project_id} not found",
        )
    _assert_project_owner(project, current_user)
    service = ProjectService(db)
    return await service.get_project_graph(project_id)


@router.get(
    "/{project_id}/ai-report",
    response_model=AIProjectReport,
    summary="Generate evidence-backed plain-English explanation and remediation report",
)
async def get_project_ai_report(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:read_own"))],
    refresh: bool = Query(False, description="Force regeneration of AI report"),
) -> AIProjectReport:
    """Return structured developer explanation and safe ordered remediation steps."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {project_id} not found",
        )
    _assert_project_owner(project, current_user)
    return await AIAnalysisService().generate_report(project, force_refresh=refresh)


@router.delete(
    "/{project_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete project",
)
async def delete_project(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("project:delete_own"))],
) -> None:
    """Delete an owned analyzed project and invalidate its isolated report caches."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found",
        )
    _assert_project_owner(project, current_user)
    await repo.delete_project(project)
    await db.commit()
    await cache_manager.invalidate_prefix(f"ai_report:{project_id}:")
