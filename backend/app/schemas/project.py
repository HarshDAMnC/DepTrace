"""Pydantic schemas for Project analysis, dependency health, and graph visualization."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ProjectDependencyOut(BaseModel):
    """Schema for an individual analyzed dependency."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    package_name: str
    version_specifier: str
    resolved_version: str | None = None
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
    vulnerabilities_count: int
    max_blast_radius_score: float
    health_score: float
    created_at: datetime
    updated_at: datetime


class ProjectDetailResponse(ProjectOut):
    """Full project detail including dependencies and analysis summary."""

    dependencies: list[ProjectDependencyOut] = []
    analysis_summary: dict[str, Any] | None = None


class AnalyzeTextRequest(BaseModel):
    """Request payload for direct manifest text analysis."""

    project_name: str = Field(default="My Analyzed Project", min_length=1, max_length=128)
    manifest_filename: str = Field(default="requirements.txt")
    manifest_content: str = Field(..., min_length=1)
    ecosystem: str = Field(default="pypi", pattern="^(pypi|npm)$")


class ProjectGraphNode(BaseModel):
    """Node formatted for Cytoscape and SVG visualization."""

    id: str
    label: str
    is_root: bool = False
    is_broken: bool = False
    broken_reason: str | None = None
    vulnerabilities_count: int = 0
    blast_radius_score: float = 0.0
    depth: int = 0
    version: str | None = None


class ProjectGraphEdge(BaseModel):
    """Edge connecting dependent to dependency."""

    source: str
    target: str
    constraint: str | None = None


class ProjectGraphResponse(BaseModel):
    """Graph structure ready for frontend rendering."""

    project_id: UUID
    project_name: str
    health_score: float
    nodes: list[ProjectGraphNode]
    edges: list[ProjectGraphEdge]
    broken_nodes_count: int
    vulnerable_nodes_count: int
