"""O(V + E) blast-radius analysis and dependency centrality calculations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.graph.adjacency_list import DependencyGraph, NodeId
from app.graph.traversal import bfs_traversal, reconstruct_path_from_parents


@dataclass
class BlastRadiusResult:
    """Quantitative result of a package-version blast-radius calculation."""

    package_id: NodeId
    package_name: str
    package_version: str | None
    total_affected_packages: int
    direct_dependents_count: int
    transitive_dependents_count: int
    max_depth: int
    impact_by_depth: dict[int, list[dict[str, Any]]]
    affected_packages: list[dict[str, Any]]
    paths_to_root: dict[str, list[str]]
    blast_radius_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_id": str(self.package_id),
            "package_name": self.package_name,
            "package_version": self.package_version,
            "total_affected_packages": self.total_affected_packages,
            "direct_dependents_count": self.direct_dependents_count,
            "transitive_dependents_count": self.transitive_dependents_count,
            "max_depth": self.max_depth,
            "blast_radius_score": self.blast_radius_score,
            "impact_by_depth": self.impact_by_depth,
            "affected_packages": self.affected_packages,
            "impacted_packages": self.affected_packages,
            "paths_to_root": self.paths_to_root,
        }


def calculate_blast_radius(
    graph: DependencyGraph,
    package_id: NodeId,
    max_depth: int | None = None,
) -> BlastRadiusResult:
    """Calculate downstream blast radius for a specific package-version node in O(V + E).

    Uses a single reverse BFS pass with parent tracking so shortest dependency paths
    from each affected node back to the target are reconstructed directly without
    running a separate path search per affected node.
    """
    node_data = graph.get_node_data(package_id)
    pkg_name = node_data.get("name", str(package_id))
    pkg_version = node_data.get("version") or node_data.get("latest_version")

    bfs_result = bfs_traversal(graph, package_id, max_depth=max_depth, reverse=True)

    node_depths: dict[NodeId, int] = bfs_result["node_depths"]
    levels: dict[int, list[NodeId]] = bfs_result["levels"]
    parents: dict[NodeId, NodeId | None] = bfs_result["parents"]

    affected_nodes = [nid for nid in bfs_result["visited_nodes"] if nid != package_id]
    direct_dependents = [nid for nid, depth in node_depths.items() if depth == 1]
    transitive_dependents = [nid for nid, depth in node_depths.items() if depth > 1]

    impact_by_depth: dict[int, list[dict[str, Any]]] = {}
    affected_packages: list[dict[str, Any]] = []
    paths_to_root: dict[str, list[str]] = {}

    for depth, nodes in levels.items():
        if depth == 0:
            continue
        level_items: list[dict[str, Any]] = []
        for nid in nodes:
            ndata = graph.get_node_data(nid)
            item = {
                "id": str(nid),
                "name": ndata.get("name", str(nid)),
                "version": ndata.get("version") or ndata.get("latest_version"),
                "ecosystem": ndata.get("ecosystem", "pypi"),
                "depth": depth,
                "is_direct": depth == 1,
            }
            level_items.append(item)
            affected_packages.append(item)

            # Reconstruct forward path: affected_node -> ... -> target_node
            path = reconstruct_path_from_parents(parents, nid, reverse_direction=True)
            if path:
                paths_to_root[str(nid)] = [str(p) for p in path]

        impact_by_depth[depth] = level_items

    total_nodes_count = graph.node_count()
    denominator = max(1, total_nodes_count - 1)
    raw_score = (len(direct_dependents) * 1.0 + len(transitive_dependents) * 0.5) / denominator
    blast_score = round(min(1.0, max(0.0, raw_score)), 3)

    return BlastRadiusResult(
        package_id=package_id,
        package_name=pkg_name,
        package_version=pkg_version,
        total_affected_packages=len(affected_nodes),
        direct_dependents_count=len(direct_dependents),
        transitive_dependents_count=len(transitive_dependents),
        max_depth=bfs_result["max_reached_depth"],
        impact_by_depth=impact_by_depth,
        affected_packages=affected_packages,
        paths_to_root=paths_to_root,
        blast_radius_score=blast_score,
    )


def compute_graph_metrics(graph: DependencyGraph) -> dict[str, Any]:
    """Compute centrality and architectural metrics for the whole graph in O(V)."""
    highest_in_degree = 0
    highest_out_degree = 0
    high_impact_package = None

    for nid in graph.nodes:
        in_deg = graph.in_degree(nid)
        out_deg = graph.out_degree(nid)

        if in_deg > highest_in_degree:
            highest_in_degree = in_deg
            high_impact_package = nid
        if out_deg > highest_out_degree:
            highest_out_degree = out_deg

    return {
        "total_nodes": graph.node_count(),
        "total_edges": graph.edge_count(),
        "highest_dependents_count": highest_in_degree,
        "highest_dependencies_count": highest_out_degree,
        "highest_impact_package_id": str(high_impact_package) if high_impact_package else None,
    }
