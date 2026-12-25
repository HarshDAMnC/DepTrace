"""Version-aware, multi-edge adjacency-list dependency graph data structure."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

NodeId = UUID | str


@dataclass
class DependencyEdge:
    """Represents a directed dependency declaration: dependent version → dependency version/target."""

    source_id: NodeId
    target_id: NodeId
    version_constraint: str | None = None
    dependency_type: str = "requires_dist"
    environment_marker: str | None = None
    resolution_status: str = "resolved"
    resolution_source: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": str(self.source_id),
            "target_id": str(self.target_id),
            "version_constraint": self.version_constraint,
            "dependency_type": self.dependency_type,
            "environment_marker": self.environment_marker,
            "resolution_status": self.resolution_status,
            "resolution_source": self.resolution_source,
            "metadata": self.metadata,
        }


class DependencyGraph:
    """Directed multi-graph representing version-aware dependency relationships.

    Edge direction convention:
        A → B means package version A depends on package version B.

    - Forward traversal yields dependencies (what this package version requires).
    - Reverse traversal yields dependents (what relies on this package version = Blast Radius).
    """

    def __init__(self) -> None:
        self.nodes: dict[NodeId, dict[str, Any]] = {}
        self.forward_adj: dict[NodeId, dict[NodeId, list[DependencyEdge]]] = {}
        self.reverse_adj: dict[NodeId, dict[NodeId, list[DependencyEdge]]] = {}

    def add_node(self, node_id: NodeId, **attrs: Any) -> None:
        """Register or update a version-aware node in the graph."""
        if node_id not in self.nodes:
            self.nodes[node_id] = dict(attrs)
            self.forward_adj[node_id] = {}
            self.reverse_adj[node_id] = {}
        else:
            self.nodes[node_id].update(attrs)

    def add_edge(
        self,
        source_id: NodeId,
        target_id: NodeId,
        version_constraint: str | None = None,
        dependency_type: str = "requires_dist",
        environment_marker: str | None = None,
        resolution_status: str = "resolved",
        resolution_source: str | None = None,
        **metadata: Any,
    ) -> DependencyEdge:
        """Add a directed dependency edge: source_id (dependent) → target_id (dependency).

        Preserves distinct declarations (different dependency_type, constraint, or marker)
        between the same source and target without silently overwriting earlier edges.
        """
        self.add_node(source_id)
        self.add_node(target_id)

        edge = DependencyEdge(
            source_id=source_id,
            target_id=target_id,
            version_constraint=version_constraint,
            dependency_type=dependency_type,
            environment_marker=environment_marker,
            resolution_status=resolution_status,
            resolution_source=resolution_source,
            metadata=metadata,
        )

        fwd_list = self.forward_adj[source_id].setdefault(target_id, [])
        # Avoid exact identical duplicate edges
        for existing in fwd_list:
            if (
                existing.dependency_type == dependency_type
                and existing.version_constraint == version_constraint
                and existing.environment_marker == environment_marker
            ):
                return existing

        fwd_list.append(edge)
        self.reverse_adj[target_id].setdefault(source_id, []).append(edge)
        return edge

    def get_dependencies(self, node_id: NodeId) -> list[NodeId]:
        """Return unique direct dependency node IDs of node_id (forward edges)."""
        return list(self.forward_adj.get(node_id, {}).keys())

    def get_dependents(self, node_id: NodeId) -> list[NodeId]:
        """Return unique direct dependent node IDs of node_id (reverse edges)."""
        return list(self.reverse_adj.get(node_id, {}).keys())

    def get_edge(self, source_id: NodeId, target_id: NodeId) -> DependencyEdge | None:
        """Return the primary edge from source_id to target_id if present."""
        edges = self.forward_adj.get(source_id, {}).get(target_id)
        return edges[0] if edges else None

    def get_edges(self, source_id: NodeId, target_id: NodeId) -> list[DependencyEdge]:
        """Return all dependency declarations from source_id to target_id."""
        return list(self.forward_adj.get(source_id, {}).get(target_id, []))

    def iter_edges(self) -> list[DependencyEdge]:
        """Return a flat list of all edges in the graph."""
        result: list[DependencyEdge] = []
        for targets in self.forward_adj.values():
            for edge_list in targets.values():
                result.extend(edge_list)
        return result

    def out_degree(self, node_id: NodeId) -> int:
        """Number of distinct target packages/versions this node depends upon directly."""
        return len(self.forward_adj.get(node_id, {}))

    def in_degree(self, node_id: NodeId) -> int:
        """Number of distinct packages/versions that depend upon this node directly."""
        return len(self.reverse_adj.get(node_id, {}))

    def node_count(self) -> int:
        return len(self.nodes)

    def edge_count(self) -> int:
        return sum(
            len(edge_list)
            for targets in self.forward_adj.values()
            for edge_list in targets.values()
        )

    def get_node_data(self, node_id: NodeId) -> dict[str, Any]:
        return self.nodes.get(node_id, {})

    def clone(self) -> DependencyGraph:
        """Create a deep copy of this dependency graph."""
        g = DependencyGraph()
        for nid, data in self.nodes.items():
            g.add_node(nid, **dict(data))
        for source, targets in self.forward_adj.items():
            for target, edge_list in targets.items():
                for edge in edge_list:
                    g.add_edge(
                        source_id=source,
                        target_id=target,
                        version_constraint=edge.version_constraint,
                        dependency_type=edge.dependency_type,
                        environment_marker=edge.environment_marker,
                        resolution_status=edge.resolution_status,
                        resolution_source=edge.resolution_source,
                        **dict(edge.metadata),
                    )
        return g

    def subgraph(self, node_subset: set[NodeId]) -> DependencyGraph:
        """Extract an induced subgraph containing only the specified nodes."""
        g = DependencyGraph()
        for nid in node_subset:
            if nid in self.nodes:
                g.add_node(nid, **dict(self.nodes[nid]))
        for source in node_subset:
            for target, edge_list in self.forward_adj.get(source, {}).items():
                if target in node_subset:
                    for edge in edge_list:
                        g.add_edge(
                            source_id=source,
                            target_id=target,
                            version_constraint=edge.version_constraint,
                            dependency_type=edge.dependency_type,
                            environment_marker=edge.environment_marker,
                            resolution_status=edge.resolution_status,
                            resolution_source=edge.resolution_source,
                            **dict(edge.metadata),
                        )
        return g
