"""Adjacency-list dependency graph data structure."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

NodeId = UUID | str


@dataclass
class DependencyEdge:
    """Represents a directed dependency edge: dependent → dependency."""

    source_id: NodeId  # Dependent package
    target_id: NodeId  # Dependency package
    version_constraint: str | None = None
    dependency_type: str = "requires_dist"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": str(self.source_id),
            "target_id": str(self.target_id),
            "version_constraint": self.version_constraint,
            "dependency_type": self.dependency_type,
            "metadata": self.metadata,
        }


class DependencyGraph:
    """Directed graph representing dependency relationships.

    Edge direction convention:
        Dependent package → Dependency package
        (e.g. fastapi → starlette)

    - Forward traversal yields dependencies (what this package needs).
    - Reverse traversal yields dependents (what relies on this package = Blast Radius).
    """

    def __init__(self) -> None:
        # node_id -> node attributes dict (name, ecosystem, latest_version, etc.)
        self.nodes: dict[NodeId, dict[str, Any]] = {}
        # source_id -> {target_id: DependencyEdge}
        self.forward_adj: dict[NodeId, dict[NodeId, DependencyEdge]] = {}
        # target_id -> {source_id: DependencyEdge}
        self.reverse_adj: dict[NodeId, dict[NodeId, DependencyEdge]] = {}

    def add_node(self, node_id: NodeId, **attrs: Any) -> None:
        """Register a node in the graph."""
        if node_id not in self.nodes:
            self.nodes[node_id] = attrs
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
        **metadata: Any,
    ) -> DependencyEdge:
        """Add a directed edge: source_id (dependent) → target_id (dependency)."""
        self.add_node(source_id)
        self.add_node(target_id)

        edge = DependencyEdge(
            source_id=source_id,
            target_id=target_id,
            version_constraint=version_constraint,
            dependency_type=dependency_type,
            metadata=metadata,
        )

        self.forward_adj[source_id][target_id] = edge
        self.reverse_adj[target_id][source_id] = edge
        return edge

    def get_dependencies(self, node_id: NodeId) -> list[NodeId]:
        """Return direct dependencies of node_id (forward edges)."""
        return list(self.forward_adj.get(node_id, {}).keys())

    def get_dependents(self, node_id: NodeId) -> list[NodeId]:
        """Return direct dependents of node_id (reverse edges)."""
        return list(self.reverse_adj.get(node_id, {}).keys())

    def get_edge(self, source_id: NodeId, target_id: NodeId) -> DependencyEdge | None:
        """Return the directed edge from source_id to target_id if it exists."""
        return self.forward_adj.get(source_id, {}).get(target_id)

    def out_degree(self, node_id: NodeId) -> int:
        """Number of packages this node depends upon directly."""
        return len(self.forward_adj.get(node_id, {}))

    def in_degree(self, node_id: NodeId) -> int:
        """Number of packages that depend upon this node directly."""
        return len(self.reverse_adj.get(node_id, {}))

    def node_count(self) -> int:
        return len(self.nodes)

    def edge_count(self) -> int:
        return sum(len(neighbors) for neighbors in self.forward_adj.values())

    def get_node_data(self, node_id: NodeId) -> dict[str, Any]:
        return self.nodes.get(node_id, {})

    def clone(self) -> DependencyGraph:
        """Create a deep copy of this dependency graph."""
        g = DependencyGraph()
        for nid, data in self.nodes.items():
            g.add_node(nid, **dict(data))
        for source, targets in self.forward_adj.items():
            for target, edge in targets.items():
                g.add_edge(
                    source_id=source,
                    target_id=target,
                    version_constraint=edge.version_constraint,
                    dependency_type=edge.dependency_type,
                    **dict(edge.metadata),
                )
        return g

    def subgraph(self, node_subset: set[NodeId]) -> DependencyGraph:
        """Extract an induced subgraph containing only the specified nodes."""
        g = DependencyGraph()
        for nid in node_subset:
            if nid in self.nodes:
                g.add_node(nid, **self.nodes[nid])
        for source in node_subset:
            for target, edge in self.forward_adj.get(source, {}).items():
                if target in node_subset:
                    g.add_edge(
                        source_id=source,
                        target_id=target,
                        version_constraint=edge.version_constraint,
                        dependency_type=edge.dependency_type,
                        **edge.metadata,
                    )
        return g
