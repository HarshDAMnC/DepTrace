"""Project upload, manifest parsing, and supply chain analysis endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_current_user, get_db
from app.db.models.user import User
from app.repositories.project_repository import ProjectRepository
from app.schemas.project import (
    AnalyzeTextRequest,
    ProjectDetailResponse,
    ProjectGraphResponse,
    ProjectOut,
)
from app.services.project_service import ProjectService

router = APIRouter(prefix="/projects", tags=["projects"])


def _assert_project_access(project, current_user: User) -> None:
    """Allow project owner, analysts, and admins to read project analysis."""
    if (
        project.owner_id
        and project.owner_id != current_user.id
        and current_user.role not in ("analyst", "admin")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this project",
        )


@router.post(
    "/analyze-text",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze manifest content directly from text",
)
async def analyze_manifest_text(
    payload: AnalyzeTextRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> ProjectDetailResponse:
    """Analyze a project's dependency manifest provided directly as raw text.

    Requires authentication (`user`, `analyst`, or `admin`).
    """
    service = ProjectService(db)
    return await service.analyze_project(
        name=payload.project_name,
        filename=payload.manifest_filename,
        content=payload.manifest_content,
        ecosystem=payload.ecosystem,
        owner_id=current_user.id,
    )


@router.post(
    "/upload",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and analyze manifest file",
)
async def upload_manifest_file(
    file: UploadFile = File(...),
    project_name: str = Form(default="Uploaded Project"),
    ecosystem: str = Form(default="pypi"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectDetailResponse:
    """Upload a requirements.txt, pyproject.toml, or package.json file for analysis."""
    try:
        raw_bytes = await file.read()
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must be UTF-8 encoded text",
        )

    service = ProjectService(db)
    return await service.analyze_project(
        name=project_name,
        filename=file.filename or "requirements.txt",
        content=content,
        ecosystem=ecosystem,
        owner_id=current_user.id,
    )


@router.get(
    "",
    response_model=list[ProjectOut],
    summary="List analyzed projects",
)
async def list_projects(
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    limit: int = 50,
    offset: int = 0,
) -> list[ProjectOut]:
    """List analyzed projects. Standard users see only their own; analysts/admins see all."""
    repo = ProjectRepository(db)
    owner_id = None if current_user.role in ("analyst", "admin") else current_user.id
    projects = await repo.list_projects(owner_id=owner_id, limit=limit, offset=offset)
    return [ProjectOut.model_validate(p) for p in projects]


@router.get(
    "/{project_id}",
    response_model=ProjectDetailResponse,
    summary="Get project analysis detail",
)
async def get_project_detail(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> ProjectDetailResponse:
    """Retrieve full analysis report including direct and broken dependencies."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {project_id} not found",
        )
    _assert_project_access(project, current_user)
    return ProjectDetailResponse.model_validate(project)


@router.get(
    "/{project_id}/graph",
    response_model=ProjectGraphResponse,
    summary="Get interactive graph data for project",
)
async def get_project_graph(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> ProjectGraphResponse:
    """Return nodes and edges representing the project's dependency graph for frontend visualization."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project with ID {project_id} not found",
        )
    _assert_project_access(project, current_user)
    service = ProjectService(db)
    return await service.get_project_graph(project_id)


@router.delete(
    "/{project_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete project",
)
async def delete_project(
    project_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> None:
    """Delete an analyzed project. Requires authentication and ownership (or admin role)."""
    repo = ProjectRepository(db)
    project = await repo.get_by_id(project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found",
        )
    if project.owner_id and project.owner_id != current_user.id and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to delete this project",
        )
    await repo.delete_project(project)
    await db.commit()
