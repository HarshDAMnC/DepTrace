"""Project repository for database persistence."""

from typing import Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.project import Project, ProjectDependency


class ProjectRepository:
    """Handles CRUD operations on Project and ProjectDependency entities."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def get_by_id(self, project_id: UUID) -> Project | None:
        """Fetch project by ID with its dependencies eagerly loaded."""
        stmt = (
            select(Project)
            .where(Project.id == project_id)
            .options(selectinload(Project.dependencies))
        )
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def list_projects(
        self,
        owner_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[Project]:
        """List projects, optionally filtered by user owner ID."""
        stmt = select(Project).order_by(Project.created_at.desc())
        if owner_id:
            stmt = stmt.where(Project.owner_id == owner_id)
        stmt = stmt.limit(limit).offset(offset)
        result = await self.db.execute(stmt)
        return result.scalars().all()

    async def create_project(self, project: Project) -> Project:
        """Add and persist a new project."""
        self.db.add(project)
        await self.db.flush()
        await self.db.refresh(project)
        return project

    async def delete_project(self, project: Project) -> None:
        """Delete a project and cascading dependencies."""
        await self.db.delete(project)
        await self.db.flush()
