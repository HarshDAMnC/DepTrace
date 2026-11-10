"""FastAPI router for dependency graph and blast radius endpoints."""

from __future__ import annotations

import logging
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_db
from app.schemas.graph import (
    BlastRadiusResponse,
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
    ecosystem: str = Query("pypi", description="Package ecosystem: pypi or npm"),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve the complete ecosystem topology graph including all packages and dependency edges."""
    service = GraphService(db)
    return await service.get_ecosystem_topology(ecosystem=ecosystem)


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
    db: AsyncSession = Depends(get_db),
):
    """Analyze the blast radius of a package if it becomes vulnerable, compromised, or removed."""
    service = GraphService(db)
    return await service.get_blast_radius(package_id=package_id, max_depth=max_depth)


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
):
    """Compare performance of Python in-memory BFS vs PostgreSQL Recursive CTE."""
    service = GraphService(db)
    return await service.compare_traversal_engines(
        package_id=package_id, max_depth=max_depth
    )
