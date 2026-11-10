"""Graph service layer coordinating algorithms, caching, and database queries."""

from __future__ import annotations

import logging
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.graph.cycle_detection import detect_cycles
from app.graph.traversal import bfs_traversal, find_shortest_path
from app.repositories.graph_repository import GraphRepository
from app.repositories.package_repository import PackageRepository
from app.schemas.graph import (
    BlastRadiusResponse,
    CyclesResponse,
    GraphEdge,
    GraphNode,
    GraphVisualizationResponse,
    PathResponse,
    TraversalComparisonResponse,
)

logger = logging.getLogger(__name__)


class GraphService:
    """Service handling dependency graph analysis and visualization."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.graph_repo = GraphRepository(db)
        self.package_repo = PackageRepository(db)

    async def get_package_subgraph(
        self,
        package_id: UUID,
        max_depth: int = 3,
        direction: str = "both",
    ) -> GraphVisualizationResponse:
        """Construct an induced subgraph centered around package_id.

        Parameters
        ----------
        direction:
            - 'forward': only dependencies of package_id
            - 'reverse': only dependents of package_id (blast radius)
            - 'both': both dependencies and dependents
        """
        pkg = await self.package_repo.get_by_id(package_id)
        if not pkg:
            return GraphVisualizationResponse()

        g = await self.graph_repo.build_in_memory_graph(ecosystem=pkg.ecosystem)

        visited_nodes: set[UUID | str] = {package_id}
        node_depth_map: dict[UUID | str, int] = {package_id: 0}

        # Forward exploration (dependencies)
        if direction in ("forward", "both"):
            fwd_bfs = bfs_traversal(g, package_id, max_depth=max_depth, reverse=False)
            visited_nodes.update(fwd_bfs["visited_nodes"])
            node_depth_map.update(fwd_bfs["node_depths"])

        # Reverse exploration (dependents)
        if direction in ("reverse", "both"):
            rev_bfs = bfs_traversal(g, package_id, max_depth=max_depth, reverse=True)
            visited_nodes.update(rev_bfs["visited_nodes"])
            for nid, d in rev_bfs["node_depths"].items():
                # For dependents, keep the depth negative or mapped
                if nid not in node_depth_map or d < node_depth_map[nid]:
                    node_depth_map[nid] = d

        # Build induced subgraph
        subgraph = g.subgraph(visited_nodes)
        has_cycles, _ = detect_cycles(subgraph)

        nodes_list: list[GraphNode] = []
        for nid in visited_nodes:
            ndata = g.get_node_data(nid)
            nodes_list.append(
                GraphNode(
                    id=str(nid),
                    name=ndata.get("name", str(nid)),
                    ecosystem=ndata.get("ecosystem", pkg.ecosystem),
                    latest_version=ndata.get("latest_version"),
                    depth=node_depth_map.get(nid, 0),
                    is_root=(nid == package_id),
                )
            )

        edges_list: list[GraphEdge] = []
        for src in visited_nodes:
            for tgt, edge in subgraph.forward_adj.get(src, {}).items():
                edges_list.append(
                    GraphEdge(
                        source_id=str(src),
                        target_id=str(tgt),
                        version_constraint=edge.version_constraint,
                        dependency_type=edge.dependency_type,
                    )
                )

        return GraphVisualizationResponse(
            root_package_id=str(package_id),
            nodes=nodes_list,
            edges=edges_list,
            total_nodes=len(nodes_list),
            total_edges=len(edges_list),
            has_cycles=has_cycles,
        )

    async def get_ecosystem_topology(
        self, ecosystem: str = "pypi"
    ) -> GraphVisualizationResponse:
        """Construct the complete dependency graph with all nodes and edges for an ecosystem."""
        g = await self.graph_repo.build_in_memory_graph(ecosystem=ecosystem)
        has_cycles, cycle_paths = detect_cycles(g)
        cyclic_nodes = {node for cycle in cycle_paths for node in cycle}

        nodes_list: list[GraphNode] = []
        for nid in g.nodes:
            ndata = g.get_node_data(nid)
            in_deg = g.in_degree(nid)
            out_deg = g.out_degree(nid)
            nodes_list.append(
                GraphNode(
                    id=str(nid),
                    name=ndata.get("name", str(nid)),
                    ecosystem=ndata.get("ecosystem", ecosystem),
                    latest_version=ndata.get("latest_version"),
                    depth=out_deg,
                    is_root=(in_deg == 0),
                    is_vulnerable=(nid in cyclic_nodes),
                )
            )

        edges_list: list[GraphEdge] = []
        for src in g.nodes:
            for tgt, edge in g.forward_adj.get(src, {}).items():
                edges_list.append(
                    GraphEdge(
                        source_id=str(src),
                        target_id=str(tgt),
                        version_constraint=edge.version_constraint,
                        dependency_type=edge.dependency_type,
                    )
                )

        return GraphVisualizationResponse(
            root_package_id=None,
            nodes=nodes_list,
            edges=edges_list,
            total_nodes=len(nodes_list),
            total_edges=len(edges_list),
            has_cycles=has_cycles,
        )

    async def get_blast_radius(
        self, package_id: UUID, max_depth: int | None = 10
    ) -> BlastRadiusResponse:
        """Compute the downstream blast radius for a package."""
        g = await self.graph_repo.build_in_memory_graph()
        result = calculate_blast_radius(g, package_id, max_depth=max_depth)
        return BlastRadiusResponse(**result.to_dict())

    async def get_shortest_path(
        self, source_id: UUID, target_id: UUID
    ) -> PathResponse:
        """Find the shortest dependency chain from source to target."""
        g = await self.graph_repo.build_in_memory_graph()
        path = find_shortest_path(g, source_id, target_id)

        if not path:
            return PathResponse(
                source_id=str(source_id),
                target_id=str(target_id),
                path_found=False,
                distance=0,
                path_nodes=[],
            )

        path_nodes: list[dict] = []
        for nid in path:
            ndata = g.get_node_data(nid)
            path_nodes.append(
                {
                    "id": str(nid),
                    "name": ndata.get("name", str(nid)),
                    "ecosystem": ndata.get("ecosystem", "pypi"),
                }
            )

        return PathResponse(
            source_id=str(source_id),
            target_id=str(target_id),
            path_found=True,
            distance=len(path) - 1,
            path_nodes=path_nodes,
        )

    async def detect_cycles(self, package_id: UUID | None = None) -> CyclesResponse:
        """Detect circular dependencies across the entire graph or a package's component."""
        g = await self.graph_repo.build_in_memory_graph()
        if package_id is not None:
            # Subgraph reachable from package_id in either direction
            fwd = bfs_traversal(g, package_id, max_depth=15, reverse=False)["visited_nodes"]
            rev = bfs_traversal(g, package_id, max_depth=15, reverse=True)["visited_nodes"]
            g = g.subgraph(set(fwd + rev))

        has_cycles, cycles = detect_cycles(g)

        cycle_details: list[list[dict]] = []
        for cycle in cycles:
            c_nodes = []
            for nid in cycle:
                ndata = g.get_node_data(nid)
                c_nodes.append({"id": str(nid), "name": ndata.get("name", str(nid))})
            cycle_details.append(c_nodes)

        return CyclesResponse(
            has_cycles=has_cycles,
            cycle_count=len(cycles),
            cycles=cycle_details,
        )

    async def compare_traversal_engines(
        self, package_id: UUID, max_depth: int = 10
    ) -> TraversalComparisonResponse:
        """Benchmark Python in-memory BFS against PostgreSQL Recursive CTE."""
        data = await self.graph_repo.compare_traversal_performance(
            package_id=package_id, max_depth=max_depth
        )
        return TraversalComparisonResponse(**data)
