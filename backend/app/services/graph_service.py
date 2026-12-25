"""Version-aware graph service coordinating O(V+E) algorithms, Redis revisions, and DB queries."""

from __future__ import annotations

import logging
import time
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.graph.cycle_detection import detect_cycles
from app.graph.traversal import bfs_traversal, find_shortest_path
from app.redis.client import cache_manager
from app.repositories.graph_repository import GraphRepository
from app.repositories.package_repository import PackageRepository
from app.schemas.graph import (
    BlastRadiusResponse,
    CustomEdgeInput,
    CyclesResponse,
    GraphEdge,
    GraphNode,
    GraphVisualizationResponse,
    PathResponse,
    TraversalComparisonResponse,
)

logger = logging.getLogger(__name__)


class GraphService:
    """Service handling version-aware dependency graph analysis and visualization."""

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
        """Construct an induced version-aware subgraph centered around a PackageVersion or Package."""
        version_id, eco = await self.graph_repo.resolve_version_node_id(package_id)
        if not version_id or not eco:
            return GraphVisualizationResponse()

        g = await self.graph_repo.build_in_memory_graph(ecosystem=eco)
        if version_id not in g.nodes:
            return GraphVisualizationResponse()

        visited_nodes: set = {version_id}
        node_depth_map: dict = {version_id: 0}

        if direction in ("forward", "both"):
            fwd_bfs = bfs_traversal(g, version_id, max_depth=max_depth, reverse=False)
            visited_nodes.update(fwd_bfs["visited_nodes"])
            node_depth_map.update(fwd_bfs["node_depths"])

        if direction in ("reverse", "both"):
            rev_bfs = bfs_traversal(g, version_id, max_depth=max_depth, reverse=True)
            visited_nodes.update(rev_bfs["visited_nodes"])
            for nid, d in rev_bfs["node_depths"].items():
                if nid not in node_depth_map or d < node_depth_map[nid]:
                    node_depth_map[nid] = d

        subgraph = g.subgraph(visited_nodes)
        has_cycles, cycle_paths = detect_cycles(subgraph)
        cyclic_nodes = {n for c in cycle_paths for n in c}

        nodes_list: list[GraphNode] = []
        for nid in visited_nodes:
            ndata = g.get_node_data(nid)
            ver = ndata.get("version")
            name = ndata.get("name", str(nid))
            nodes_list.append(
                GraphNode(
                    id=str(nid),
                    name=name,
                    version=ver,
                    label=ndata.get("label") or (f"{name}@{ver}" if ver else name),
                    package_id=ndata.get("package_id"),
                    version_id=ndata.get("version_id"),
                    ecosystem=ndata.get("ecosystem", eco),
                    latest_version=ndata.get("latest_version"),
                    depth=node_depth_map.get(nid, 0),
                    is_root=(nid == version_id),
                    is_cyclic=(nid in cyclic_nodes),
                    in_degree=subgraph.in_degree(nid),
                    out_degree=subgraph.out_degree(nid),
                    resolution_status=ndata.get("resolution_status", "resolved"),
                    resolution_source=ndata.get("resolution_source"),
                )
            )

        edges_list = [
            GraphEdge(
                source_id=str(edge.source_id),
                target_id=str(edge.target_id),
                version_constraint=edge.version_constraint,
                dependency_type=edge.dependency_type,
                environment_marker=edge.environment_marker,
                resolution_status=edge.resolution_status,
                resolution_source=edge.resolution_source,
            )
            for edge in subgraph.iter_edges()
        ]

        return GraphVisualizationResponse(
            root_package_id=str(version_id),
            ecosystem=eco,
            nodes=nodes_list,
            edges=edges_list,
            total_nodes=len(nodes_list),
            total_edges=len(edges_list),
            has_cycles=has_cycles,
        )

    async def get_ecosystem_topology(
        self,
        ecosystem: str = "pypi",
        limit: int = 250,
        offset: int = 0,
    ) -> GraphVisualizationResponse:
        """Construct the version-aware ecosystem topology graph in O(V + E) with revisioned Redis caching."""
        eco_key = ecosystem.lower()
        revision = await self.graph_repo.get_graph_revision(eco_key)
        cache_key = f"graph:snapshot:{eco_key}:rev{revision}:l{limit}:o{offset}:v2"

        async def _compute() -> dict:
            eco_filter = None if eco_key == "all" else eco_key
            g = await self.graph_repo.build_in_memory_graph(ecosystem=eco_filter)
            has_cycles, cycle_paths = detect_cycles(g)
            cyclic_nodes = {node for cycle in cycle_paths for node in cycle}

            all_node_ids = sorted(
                g.nodes.keys(),
                key=lambda nid: (
                    -g.in_degree(nid),
                    g.get_node_data(nid).get("name", str(nid)),
                    g.get_node_data(nid).get("version") or "",
                ),
            )
            page_ids = all_node_ids[offset : offset + limit]
            page_set = set(page_ids)
            total_n = max(1, g.node_count() - 1)

            nodes_list: list[GraphNode] = []
            for nid in page_ids:
                ndata = g.get_node_data(nid)
                in_deg = g.in_degree(nid)
                out_deg = g.out_degree(nid)
                ver = ndata.get("version")
                name = ndata.get("name", str(nid))
                nodes_list.append(
                    GraphNode(
                        id=str(nid),
                        name=name,
                        version=ver,
                        label=ndata.get("label") or (f"{name}@{ver}" if ver else name),
                        package_id=ndata.get("package_id"),
                        version_id=ndata.get("version_id"),
                        ecosystem=ndata.get("ecosystem", eco_key),
                        latest_version=ndata.get("latest_version"),
                        depth=out_deg,
                        is_root=(in_deg == 0),
                        is_vulnerable=False,
                        is_cyclic=(nid in cyclic_nodes),
                        in_degree=in_deg,
                        out_degree=out_deg,
                        blast_radius_score=round(min(1.0, in_deg / total_n), 3),
                        resolution_status=ndata.get("resolution_status", "resolved"),
                        resolution_source=ndata.get("resolution_source"),
                    )
                )

            edges_list = [
                GraphEdge(
                    source_id=str(edge.source_id),
                    target_id=str(edge.target_id),
                    version_constraint=edge.version_constraint,
                    dependency_type=edge.dependency_type,
                    environment_marker=edge.environment_marker,
                    resolution_status=edge.resolution_status,
                    resolution_source=edge.resolution_source,
                )
                for edge in g.iter_edges()
                if edge.source_id in page_set and edge.target_id in page_set
            ]

            resp = GraphVisualizationResponse(
                root_package_id=None,
                ecosystem=eco_key,
                revision=revision,
                nodes=nodes_list,
                edges=edges_list,
                total_nodes=len(nodes_list),
                total_edges=len(edges_list),
                has_cycles=has_cycles,
            )
            return resp.model_dump()

        payload, _hit = await cache_manager.get_or_set(cache_key, _compute, ttl_seconds=300)
        if payload.get("total_nodes", 0) == 0:
            await cache_manager.delete(cache_key)
        return GraphVisualizationResponse.model_validate(payload)

    async def get_blast_radius(
        self,
        package_id: UUID,
        max_depth: int | None = 10,
        algorithm: str = "bfs",
    ) -> BlastRadiusResponse:
        """Compute version-aware downstream blast radius using O(V+E) BFS or Recursive CTE."""
        version_id, eco = await self.graph_repo.resolve_version_node_id(package_id)
        if not version_id:
            return BlastRadiusResponse(
                package_id=str(package_id),
                package_name=str(package_id),
                total_affected_packages=0,
                direct_dependents_count=0,
                transitive_dependents_count=0,
                max_depth=0,
                blast_radius_score=0.0,
                algorithm=algorithm,
            )

        eco_key = (eco or "pypi").lower()
        revision = await self.graph_repo.get_graph_revision(eco_key)
        cache_key = f"graph:blast:{version_id}:{max_depth}:{algorithm}:rev{revision}:v2"

        async def _compute() -> dict:
            if algorithm == "cte":
                t_sql = time.perf_counter()
                cte_rows = await self.graph_repo.traverse_dependents_cte(
                    version_id, max_depth=max_depth or 10
                )
                exec_ms = round((time.perf_counter() - t_sql) * 1000, 3)

                g = await self.graph_repo.build_in_memory_graph(ecosystem=eco_key)
                ndata = g.get_node_data(version_id)
                pkg_name = ndata.get("name", str(version_id))
                pkg_ver = ndata.get("version")
                total_nodes = max(2, g.node_count())

                impact_by_depth: dict[int, list[dict]] = {}
                affected_packages: list[dict] = []
                direct_count = 0
                transitive_count = 0
                max_reached = 0

                for row in sorted(cte_rows, key=lambda r: (r["depth"], r["package_name"])):
                    depth = int(row["depth"])
                    if depth == 0:
                        continue
                    if depth == 1:
                        direct_count += 1
                    else:
                        transitive_count += 1
                    max_reached = max(max_reached, depth)

                    item = {
                        "id": row["version_id"],
                        "package_id": row["package_id"],
                        "name": row["package_name"],
                        "version": row.get("version"),
                        "ecosystem": row["ecosystem"],
                        "depth": depth,
                        "is_direct": depth == 1,
                    }
                    affected_packages.append(item)
                    impact_by_depth.setdefault(depth, []).append(item)

                denominator = max(1, total_nodes - 1)
                raw_score = (direct_count * 1.0 + transitive_count * 0.5) / denominator
                score = round(min(1.0, max(0.0, raw_score)), 3)

                return BlastRadiusResponse(
                    package_id=str(version_id),
                    package_name=pkg_name,
                    package_version=pkg_ver,
                    total_affected_packages=len(affected_packages),
                    direct_dependents_count=direct_count,
                    transitive_dependents_count=transitive_count,
                    max_depth=max_reached,
                    blast_radius_score=score,
                    algorithm="cte",
                    graph_build_ms=0.0,
                    execution_time_ms=exec_ms,
                    impact_by_depth=impact_by_depth,
                    affected_packages=affected_packages,
                    impacted_packages=affected_packages,
                    paths_to_root={},
                ).model_dump()

            # Python reverse BFS: measure graph load and traversal separately
            t_build = time.perf_counter()
            g = await self.graph_repo.build_in_memory_graph(ecosystem=eco_key)
            build_ms = round((time.perf_counter() - t_build) * 1000, 3)

            t_trav = time.perf_counter()
            result = calculate_blast_radius(g, version_id, max_depth=max_depth)
            exec_ms = round((time.perf_counter() - t_trav) * 1000, 3)

            payload = result.to_dict()
            payload["algorithm"] = "bfs"
            payload["graph_build_ms"] = build_ms
            payload["execution_time_ms"] = exec_ms
            return BlastRadiusResponse(**payload).model_dump()

        data, _hit = await cache_manager.get_or_set(cache_key, _compute, ttl_seconds=300)
        return BlastRadiusResponse.model_validate(data)

    async def simulate_custom_blast_radius(
        self,
        target_package: str,
        custom_edges: list[CustomEdgeInput],
        max_depth: int = 10,
        include_ecosystem_graph: bool = True,
        ecosystem: str = "pypi",
    ) -> BlastRadiusResponse:
        """Simulate blast radius dynamically on arbitrary custom edges and/or the DB graph."""
        t0 = time.perf_counter()
        sim_graph = DependencyGraph()

        if include_ecosystem_graph:
            db_graph = await self.graph_repo.build_in_memory_graph(ecosystem=ecosystem)
            for nid in db_graph.nodes:
                ndata = db_graph.get_node_data(nid)
                pkg_name = str(ndata.get("name", nid)).lower()
                ver = ndata.get("version")
                key = f"{pkg_name}@{ver}" if "@" in target_package and ver else pkg_name
                sim_graph.add_node(
                    key,
                    name=ndata.get("name", pkg_name),
                    version=ver,
                    ecosystem=ndata.get("ecosystem", ecosystem),
                    latest_version=ndata.get("latest_version"),
                )
            for edge in db_graph.iter_edges():
                sdata = db_graph.get_node_data(edge.source_id)
                tdata = db_graph.get_node_data(edge.target_id)
                sname = str(sdata.get("name", edge.source_id)).lower()
                tname = str(tdata.get("name", edge.target_id)).lower()
                skey = f"{sname}@{sdata.get('version')}" if "@" in target_package and sdata.get("version") else sname
                tkey = f"{tname}@{tdata.get('version')}" if "@" in target_package and tdata.get("version") else tname
                sim_graph.add_edge(
                    source_id=skey,
                    target_id=tkey,
                    version_constraint=edge.version_constraint,
                    dependency_type=edge.dependency_type,
                )

        for ce in custom_edges:
            s_name = ce.source.strip().lower()
            t_name = ce.target.strip().lower()
            if s_name and t_name:
                sim_graph.add_node(s_name, name=ce.source.strip(), ecosystem=ecosystem)
                sim_graph.add_node(t_name, name=ce.target.strip(), ecosystem=ecosystem)
                sim_graph.add_edge(
                    source_id=s_name,
                    target_id=t_name,
                    version_constraint=ce.version_constraint,
                )

        target_key = target_package.strip().lower()
        if target_key not in sim_graph.nodes:
            sim_graph.add_node(target_key, name=target_package.strip(), ecosystem=ecosystem)

        result = calculate_blast_radius(sim_graph, target_key, max_depth=max_depth)
        duration_ms = round((time.perf_counter() - t0) * 1000, 3)
        payload = result.to_dict()
        payload["algorithm"] = "custom-bfs"
        payload["execution_time_ms"] = duration_ms
        return BlastRadiusResponse(**payload)

    async def get_shortest_path(
        self, source_id: UUID, target_id: UUID
    ) -> PathResponse:
        """Find the shortest version-aware dependency chain from source to target."""
        src_ver_id, eco = await self.graph_repo.resolve_version_node_id(source_id)
        tgt_ver_id, _ = await self.graph_repo.resolve_version_node_id(target_id)
        if not src_ver_id or not tgt_ver_id:
            return PathResponse(
                source_id=str(source_id),
                target_id=str(target_id),
                path_found=False,
                distance=0,
                path_nodes=[],
            )

        g = await self.graph_repo.build_in_memory_graph(ecosystem=eco)
        path = find_shortest_path(g, src_ver_id, tgt_ver_id)

        if not path:
            return PathResponse(
                source_id=str(src_ver_id),
                target_id=str(tgt_ver_id),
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
                    "version": ndata.get("version"),
                    "ecosystem": ndata.get("ecosystem", eco or "pypi"),
                }
            )

        return PathResponse(
            source_id=str(src_ver_id),
            target_id=str(tgt_ver_id),
            path_found=True,
            distance=len(path) - 1,
            path_nodes=path_nodes,
        )

    async def detect_cycles(self, package_id: UUID | None = None) -> CyclesResponse:
        """Detect circular dependencies across the version-aware graph or a node's component."""
        eco = None
        ver_id = None
        if package_id is not None:
            ver_id, eco = await self.graph_repo.resolve_version_node_id(package_id)

        g = await self.graph_repo.build_in_memory_graph(ecosystem=eco)
        if ver_id is not None and ver_id in g.nodes:
            fwd = bfs_traversal(g, ver_id, max_depth=15, reverse=False)["visited_nodes"]
            rev = bfs_traversal(g, ver_id, max_depth=15, reverse=True)["visited_nodes"]
            g = g.subgraph(set(fwd + rev))

        has_cycles, cycles = detect_cycles(g)

        cycle_details: list[list[dict]] = []
        for cycle in cycles:
            c_nodes = []
            for nid in cycle:
                ndata = g.get_node_data(nid)
                c_nodes.append(
                    {
                        "id": str(nid),
                        "name": ndata.get("name", str(nid)),
                        "version": ndata.get("version"),
                    }
                )
            cycle_details.append(c_nodes)

        return CyclesResponse(
            has_cycles=has_cycles,
            cycle_count=len(cycles),
            cycles=cycle_details,
        )

    async def compare_traversal_performance(
        self, package_id: UUID, max_depth: int = 10
    ) -> TraversalComparisonResponse:
        """Benchmark pure Python BFS traversal against PostgreSQL Recursive CTE."""
        data = await self.graph_repo.compare_traversal_performance(
            identifier=package_id, max_depth=max_depth
        )
        return TraversalComparisonResponse(**data)
