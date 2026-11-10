"""Pydantic schemas for graph visualization and analytics."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class GraphNode(BaseModel):
    """Node format compatible with Cytoscape.js and visualization engines."""

    id: str
    name: str
    ecosystem: str = "pypi"
    latest_version: str | None = None
    depth: int = 0
    is_root: bool = False
    is_vulnerable: bool = False


class GraphEdge(BaseModel):
    """Directed edge: source_id (dependent) → target_id (dependency)."""

    source_id: str
    target_id: str
    version_constraint: str | None = None
    dependency_type: str = "requires_dist"


class GraphVisualizationResponse(BaseModel):
    """Complete graph structure for visualization."""

    root_package_id: str | None = None
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    total_nodes: int = 0
    total_edges: int = 0
    has_cycles: bool = False


class BlastRadiusResponse(BaseModel):
    """Quantitative blast radius analysis report."""

    package_id: str
    package_name: str
    total_affected_packages: int
    direct_dependents_count: int
    transitive_dependents_count: int
    max_depth: int
    blast_radius_score: float = 0.0
    impact_by_depth: dict[int, list[dict[str, Any]]] = {}
    affected_packages: list[dict[str, Any]] = []
    impacted_packages: list[dict[str, Any]] = []
    paths_to_root: dict[str, list[str]] = {}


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
    python_duration_ms: float
    sql_duration_ms: float
    python_nodes_count: int
    sql_nodes_count: int
    results_match: bool
    comparison_notes: str
