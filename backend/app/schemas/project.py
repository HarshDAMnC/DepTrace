"""Pydantic schemas for Project analysis, dependency health, and version-aware graphs."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ProjectDependencyOut(BaseModel):
    """Schema for an individual analyzed dependency (direct or transitive)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    package_name: str
    version_specifier: str
    resolved_version: str | None = None
    resolved_version_id: UUID | None = None
    resolution_status: str = "unresolved"
    resolution_source: str | None = None
    dependency_type: str = "runtime"
    environment_marker: str | None = None
    latest_available_version: str | None = None
    is_outdated: bool = False
    parent_package_key: str | None = None
    dependency_path: list[str] | None = None
    vulnerabilities_json: list[dict[str, Any]] | None = None
    is_direct: bool
    is_broken: bool
    broken_reason: str | None = None
    vulnerabilities_count: int = 0
    blast_radius_score: float = 0.0
    impacted_nodes_count: int = 0
    dependency_depth: int = 1


class ProjectOut(BaseModel):
    """Schema for project metadata summary."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None = None
    owner_id: UUID | None = None
    ecosystem: str
    status: str
    manifest_filename: str
    total_dependencies: int
    direct_dependencies: int
    transitive_dependencies: int
    broken_dependencies_count: int
    resolved_dependencies_count: int = 0
    inferred_dependencies_count: int = 0
    unresolved_dependencies_count: int = 0
    vulnerabilities_count: int
    max_blast_radius_score: float
    health_score: float
    health_model_version: str = "2.0.0"
    coverage_percent: float = 100.0
    analysis_status: str = "complete"
    created_at: datetime
    updated_at: datetime


class ProjectDetailResponse(ProjectOut):
    """Full project detail including dependencies, health dimensions, and summary."""

    dependencies: list[ProjectDependencyOut] = []
    analysis_summary: dict[str, Any] | None = None


class AnalyzeTextRequest(BaseModel):
    """Request payload for direct manifest (and optional lockfile) text analysis."""

    project_name: str = Field(default="My Analyzed Project", min_length=1, max_length=128)
    manifest_filename: str = Field(default="requirements.txt")
    manifest_content: str = Field(..., min_length=1)
    lockfile_filename: str | None = None
    lockfile_content: str | None = None
    ecosystem: str = Field(default="pypi", pattern="^(pypi|npm)$")


class ProjectGraphNode(BaseModel):
    """Version-aware node formatted for graph visualization."""

    id: str
    label: str
    package_name: str | None = None
    version: str | None = None
    is_root: bool = False
    is_direct: bool = False
    is_broken: bool = False
    broken_reason: str | None = None
    resolution_status: str = "resolved"
    resolution_source: str | None = None
    dependency_type: str = "runtime"
    vulnerabilities_count: int = 0
    blast_radius_score: float = 0.0
    depth: int = 0


class ProjectGraphEdge(BaseModel):
    """Directed edge: source (dependent) -> target (dependency)."""

    source: str
    target: str
    constraint: str | None = None
    dependency_type: str = "runtime"
    resolution_status: str = "resolved"
    resolution_source: str | None = None


class ProjectGraphResponse(BaseModel):
    """Version-aware graph structure ready for frontend rendering."""

    project_id: UUID
    project_name: str
    health_score: float
    analysis_status: str = "complete"
    coverage_percent: float = 100.0
    nodes: list[ProjectGraphNode]
    edges: list[ProjectGraphEdge]
    broken_nodes_count: int
    vulnerable_nodes_count: int
