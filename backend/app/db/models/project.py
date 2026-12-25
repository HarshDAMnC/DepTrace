"""Project and ProjectDependency database models for user-uploaded projects."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.user import User

UUID_TYPE = PG_UUID(as_uuid=True).with_variant(Uuid, "sqlite")
JSON_TYPE = JSONB().with_variant(JSON, "sqlite")


class Project(Base):
    """A user project analyzed for dependency health and blast radius."""

    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE, primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_TYPE,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    ecosystem: Mapped[str] = mapped_column(String(32), default="pypi", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="analyzed", nullable=False)
    manifest_filename: Mapped[str] = mapped_column(
        String(255), default="requirements.txt", nullable=False
    )
    manifest_content: Mapped[str | None] = mapped_column(Text, nullable=True)

    total_dependencies: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    direct_dependencies: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    transitive_dependencies: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    broken_dependencies_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    vulnerabilities_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    max_blast_radius_score: Mapped[float] = mapped_column(
        Float, default=0.0, nullable=False
    )
    health_score: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    health_model_version: Mapped[str] = mapped_column(
        String(32), default="2.0.0", nullable=False
    )
    coverage_percent: Mapped[float] = mapped_column(
        Float, default=100.0, nullable=False
    )
    analysis_status: Mapped[str] = mapped_column(
        String(32), default="complete", nullable=False
    )
    resolved_dependencies_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    inferred_dependencies_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    unresolved_dependencies_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    analysis_summary: Mapped[dict[str, Any] | None] = mapped_column(
        JSON_TYPE, nullable=True
    )
    graph_snapshot: Mapped[dict[str, Any] | None] = mapped_column(
        JSON_TYPE, nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    owner: Mapped[User | None] = relationship("User", back_populates="projects")
    dependencies: Mapped[list[ProjectDependency]] = relationship(
        "ProjectDependency",
        back_populates="project",
        cascade="all, delete-orphan",
        order_by="ProjectDependency.is_broken.desc(), ProjectDependency.blast_radius_score.desc()",
    )

    def __repr__(self) -> str:
        return f"<Project {self.name} (broken={self.broken_dependencies_count}, vulns={self.vulnerabilities_count})>"


class ProjectDependency(Base):
    """An analyzed dependency belonging to an uploaded project."""

    __tablename__ = "project_dependencies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE, primary_key=True, default=uuid.uuid4
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    package_name: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    version_specifier: Mapped[str] = mapped_column(
        String(128), default="", nullable=False
    )
    resolved_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    resolved_version_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_TYPE,
        ForeignKey("package_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    resolution_status: Mapped[str] = mapped_column(
        String(32), default="unresolved", nullable=False
    )
    resolution_source: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dependency_type: Mapped[str] = mapped_column(
        String(32), default="runtime", nullable=False
    )
    environment_marker: Mapped[str | None] = mapped_column(String(255), nullable=True)
    latest_available_version: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    is_outdated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    parent_package_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    dependency_path: Mapped[list[str] | None] = mapped_column(JSON_TYPE, nullable=True)
    vulnerabilities_json: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSON_TYPE, nullable=True
    )
    is_direct: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_broken: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    broken_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    vulnerabilities_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    blast_radius_score: Mapped[float] = mapped_column(
        Float, default=0.0, nullable=False
    )
    impacted_nodes_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    dependency_depth: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )

    project: Mapped[Project] = relationship("Project", back_populates="dependencies")

    __table_args__ = (
        Index("ix_project_deps_project_package", "project_id", "package_name"),
    )

    def __repr__(self) -> str:
        return f"<ProjectDependency {self.package_name} (broken={self.is_broken})>"
