"""Strongly Connected Components (Tarjan's algorithm) and DAG condensation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.graph.adjacency_list import DependencyGraph, NodeId


@dataclass
class CondensedNode:
    """Represents a component (one or more packages) in a condensed DAG."""

    component_id: int
    members: list[NodeId]
    is_cyclic: bool  # True if component contains > 1 node or has a self-loop


class TarjanSCC:
    """Tarjan's Strongly Connected Components algorithm.

    Runs in linear time O(V + E) using DFS discovery indices, low-link values,
    and an evaluation stack.
    """

    def __init__(self, graph: DependencyGraph) -> None:
        self.graph = graph
        self.index = 0
        self.indices: dict[NodeId, int] = {}
        self.low_links: dict[NodeId, int] = {}
        self.on_stack: dict[NodeId, bool] = {}
        self.stack: list[NodeId] = []
        self.sccs: list[list[NodeId]] = []

    def compute_sccs(self) -> list[list[NodeId]]:
        """Compute all strongly connected components."""
        self.index = 0
        self.indices.clear()
        self.low_links.clear()
        self.on_stack.clear()
        self.stack.clear()
        self.sccs.clear()

        for node in self.graph.nodes:
            if node not in self.indices:
                self._strong_connect(node)

        return self.sccs

    def _strong_connect(self, node: NodeId) -> None:
        self.indices[node] = self.index
        self.low_links[node] = self.index
        self.index += 1
        self.stack.append(node)
        self.on_stack[node] = True

        for neighbor in self.graph.get_dependencies(node):
            if neighbor not in self.indices:
                # Neighbor has not yet been visited; recurse
                self._strong_connect(neighbor)
                self.low_links[node] = min(self.low_links[node], self.low_links[neighbor])
            elif self.on_stack.get(neighbor, False):
                # Neighbor is on stack and hence in the current SCC
                self.low_links[node] = min(self.low_links[node], self.indices[neighbor])

        # If node is a root node of an SCC, pop stack and generate SCC
        if self.low_links[node] == self.indices[node]:
            current_scc: list[NodeId] = []
            while True:
                w = self.stack.pop()
                self.on_stack[w] = False
                current_scc.append(w)
                if w == node:
                    break
            self.sccs.append(current_scc)


def condense_dag(graph: DependencyGraph) -> tuple[DependencyGraph, dict[NodeId, int], list[CondensedNode]]:
    """Condense all Strongly Connected Components into an acyclic quotient DAG.

    Returns
    -------
    tuple:
        (condensed_graph, node_to_component_map, list_of_condensed_nodes)
    """
    tarjan = TarjanSCC(graph)
    sccs = tarjan.compute_sccs()

    node_to_comp: dict[NodeId, int] = {}
    condensed_nodes: list[CondensedNode] = []
    condensed_graph = DependencyGraph()

    for comp_id, members in enumerate(sccs):
        # A component is cyclic if it has > 1 member, or a single member with a self-loop
        is_cyclic = len(members) > 1
        if not is_cyclic and members:
            # check self-loop
            single = members[0]
            if single in graph.get_dependencies(single):
                is_cyclic = True

        cnode = CondensedNode(component_id=comp_id, members=members, is_cyclic=is_cyclic)
        condensed_nodes.append(cnode)

        comp_label = f"SCC-{comp_id}:" + ",".join(str(m) for m in members[:3])
        condensed_graph.add_node(comp_id, label=comp_label, members=members, is_cyclic=is_cyclic)

        for m in members:
            node_to_comp[m] = comp_id

    # Add edges between distinct components in the condensed DAG
    for source in graph.nodes:
        source_comp = node_to_comp[source]
        for target in graph.get_dependencies(source):
            target_comp = node_to_comp[target]
            if source_comp != target_comp:
                condensed_graph.add_edge(source_comp, target_comp)

    return condensed_graph, node_to_comp, condensed_nodes
