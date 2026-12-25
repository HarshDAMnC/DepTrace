"""FastAPI router for dependency graph and blast radius endpoints."""

from __future__ import annotations

import logging
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_db, require_permission
from app.db.models.user import User
from app.schemas.graph import (
    BlastRadiusResponse,
    CustomBlastRadiusRequest,
    CyclesResponse,
    GraphVisualizationResponse,
    PathResponse,
    TraversalComparisonResponse,
)
from app.services.graph_service import GraphService

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/graph", tags=["graph"])


@router.get("/topology", response_model=GraphVisualizationResponse)
async def get_ecosystem_topology(
    ecosystem: str = Query(
        "pypi",
        pattern="^(pypi|npm|all)$",
        description="Package ecosystem: pypi, npm, or all",
    ),
    limit: int = Query(250, ge=1, le=1000, description="Maximum number of nodes to return"),
    offset: int = Query(0, ge=0, description="Node pagination offset"),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve the version-aware ecosystem topology graph including nodes and edges."""
    service = GraphService(db)
    return await service.get_ecosystem_topology(
        ecosystem=ecosystem, limit=limit, offset=offset
    )


@router.get("/package/{package_id}", response_model=GraphVisualizationResponse)
async def get_package_graph(
    package_id: UUID,
    max_depth: int = Query(3, ge=1, le=10, description="Maximum traversal depth"),
    direction: str = Query(
        "both",
        pattern="^(forward|reverse|both)$",
        description="Exploration direction: forward (dependencies), reverse (dependents), or both",
    ),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve the interactive dependency subgraph centered around a package."""
    service = GraphService(db)
    result = await service.get_package_subgraph(
        package_id=package_id, max_depth=max_depth, direction=direction
    )
    if result.total_nodes == 0:
        raise HTTPException(status_code=404, detail="Package not found")
    return result


@router.get("/dependencies/{package_id}", response_model=GraphVisualizationResponse)
async def get_dependencies_graph(
    package_id: UUID,
    max_depth: int = Query(5, ge=1, le=15),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve all upstream dependencies required by this package (forward traversal)."""
    service = GraphService(db)
    return await service.get_package_subgraph(
        package_id=package_id, max_depth=max_depth, direction="forward"
    )


@router.get("/dependents/{package_id}", response_model=GraphVisualizationResponse)
async def get_dependents_graph(
    package_id: UUID,
    max_depth: int = Query(5, ge=1, le=15),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve all downstream packages that depend on this package (reverse traversal)."""
    service = GraphService(db)
    return await service.get_package_subgraph(
        package_id=package_id, max_depth=max_depth, direction="reverse"
    )


@router.get("/blast-radius/{package_id}", response_model=BlastRadiusResponse)
async def get_blast_radius(
    package_id: UUID,
    max_depth: int = Query(10, ge=1, le=20, description="Maximum impact search depth"),
    algorithm: str = Query(
        "bfs",
        pattern="^(bfs|cte)$",
        description="Traversal engine: bfs (in-memory) or cte (PostgreSQL Recursive CTE)",
    ),
    db: AsyncSession = Depends(get_db),
    _analyst: User = Depends(require_permission("graph:blast_radius")),
):
    """Analyze the blast radius of a package version (requires `graph:blast_radius`)."""
    service = GraphService(db)
    return await service.get_blast_radius(
        package_id=package_id, max_depth=max_depth, algorithm=algorithm
    )


@router.post("/simulate-custom", response_model=BlastRadiusResponse)
async def simulate_custom_blast_radius(
    payload: CustomBlastRadiusRequest,
    db: AsyncSession = Depends(get_db),
    _analyst: User = Depends(require_permission("graph:blast_radius")),
):
    """Simulate blast radius dynamically for any custom target and dependency graph (analyst+)."""
    service = GraphService(db)
    return await service.simulate_custom_blast_radius(
        target_package=payload.target_package,
        custom_edges=payload.edges,
        max_depth=payload.max_depth,
        include_ecosystem_graph=payload.include_ecosystem_graph,
        ecosystem=payload.ecosystem,
    )


@router.get("/path", response_model=PathResponse)
async def get_dependency_path(
    source_id: UUID = Query(..., description="Dependent package ID"),
    target_id: UUID = Query(..., description="Target dependency package ID"),
    db: AsyncSession = Depends(get_db),
):
    """Find the shortest dependency path between two packages."""
    service = GraphService(db)
    return await service.get_shortest_path(source_id=source_id, target_id=target_id)


@router.get("/cycles", response_model=CyclesResponse)
async def check_all_cycles(
    db: AsyncSession = Depends(get_db),
):
    """Detect circular dependency loops across the full ecosystem graph."""
    service = GraphService(db)
    return await service.detect_cycles(package_id=None)


@router.get("/cycles/{package_id}", response_model=CyclesResponse)
async def check_package_cycles(
    package_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """Detect circular dependency loops involving or connected to a specific package."""
    service = GraphService(db)
    return await service.detect_cycles(package_id=package_id)


@router.get(
    "/compare-traversal/{package_id}",
    response_model=TraversalComparisonResponse,
)
async def compare_traversal_performance(
    package_id: UUID,
    max_depth: int = Query(10, ge=1, le=15),
    db: AsyncSession = Depends(get_db),
    _analyst: User = Depends(require_permission("graph:compare_traversal")),
):
    """Compare performance of Python in-memory BFS vs PostgreSQL Recursive CTE (analyst+)."""
    service = GraphService(db)
    return await service.compare_traversal_performance(
        package_id=package_id, max_depth=max_depth
    )
