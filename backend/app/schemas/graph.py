"""Pydantic schemas for graph visualization and analytics."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class GraphNode(BaseModel):
    """Version-aware node representation for graph visualization and analysis."""

    id: str
    name: str
    version: str | None = None
    label: str | None = None
    package_id: str | None = None
    version_id: str | None = None
    ecosystem: str = "pypi"
    latest_version: str | None = None
    depth: int = 0
    is_root: bool = False
    is_vulnerable: bool = False
    is_cyclic: bool = False
    in_degree: int = 0
    out_degree: int = 0
    blast_radius_score: float = 0.0
    resolution_status: str = "resolved"
    resolution_source: str | None = None


class GraphEdge(BaseModel):
    """Directed dependency edge: source_id (dependent) → target_id (dependency)."""

    source_id: str
    target_id: str
    version_constraint: str | None = None
    dependency_type: str = "requires_dist"
    environment_marker: str | None = None
    resolution_status: str = "resolved"
    resolution_source: str | None = None


class GraphVisualizationResponse(BaseModel):
    """Complete graph structure for visualization."""

    root_package_id: str | None = None
    ecosystem: str = "pypi"
    revision: int = 1
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    total_nodes: int = 0
    total_edges: int = 0
    has_cycles: bool = False


class BlastRadiusResponse(BaseModel):
    """Quantitative version-aware blast radius analysis report."""

    package_id: str
    package_name: str
    package_version: str | None = None
    total_affected_packages: int
    direct_dependents_count: int
    transitive_dependents_count: int
    max_depth: int
    blast_radius_score: float = 0.0
    algorithm: str = "bfs"
    graph_build_ms: float = 0.0
    execution_time_ms: float = 0.0
    impact_by_depth: dict[int, list[dict[str, Any]]] = {}
    affected_packages: list[dict[str, Any]] = []
    impacted_packages: list[dict[str, Any]] = []
    paths_to_root: dict[str, list[str]] = {}


class CustomEdgeInput(BaseModel):
    """Custom directed dependency edge: source (dependent) -> target (dependency)."""

    source: str = Field(..., min_length=1, max_length=128)
    target: str = Field(..., min_length=1, max_length=128)
    version_constraint: str | None = None


class CustomBlastRadiusRequest(BaseModel):
    """Payload to simulate blast radius on an arbitrary/custom dependency graph."""

    target_package: str = Field(..., min_length=1, max_length=128)
    edges: list[CustomEdgeInput] = Field(default_factory=list)
    max_depth: int = Field(default=10, ge=1, le=20)
    include_ecosystem_graph: bool = True
    ecosystem: str = Field(default="pypi", pattern="^(pypi|npm)$")


class PathResponse(BaseModel):
    """Shortest dependency path response."""

    source_id: str
    target_id: str
    path_found: bool
    distance: int = 0
    path_nodes: list[dict[str, Any]] = []


class CyclesResponse(BaseModel):
    """Cycle detection report."""

    has_cycles: bool
    cycle_count: int
    cycles: list[list[dict[str, Any]]] = []


class TraversalComparisonResponse(BaseModel):
    """Performance benchmark between Python BFS and PostgreSQL CTE."""

    package_id: str
    package_name: str
    graph_build_ms: float = 0.0
    python_duration_ms: float
    sql_duration_ms: float
    python_nodes_count: int
    sql_nodes_count: int
    results_match: bool
    comparison_notes: str
