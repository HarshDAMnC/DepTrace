"""Iterative Tarjan's Strongly Connected Components and DAG condensation."""

from __future__ import annotations

from dataclasses import dataclass

from app.graph.adjacency_list import DependencyGraph, NodeId


@dataclass
class CondensedNode:
    """Represents a component (one or more package versions) in a condensed DAG."""

    component_id: int
    members: list[NodeId]
    is_cyclic: bool


class TarjanSCC:
    """Iterative Tarjan's Strongly Connected Components algorithm in O(V + E)."""

    def __init__(self, graph: DependencyGraph) -> None:
        self.graph = graph
        self.index = 0
        self.indices: dict[NodeId, int] = {}
        self.low_links: dict[NodeId, int] = {}
        self.on_stack: dict[NodeId, bool] = {}
        self.stack: list[NodeId] = []
        self.sccs: list[list[NodeId]] = []

    def compute_sccs(self) -> list[list[NodeId]]:
        """Compute all strongly connected components iteratively."""
        self.index = 0
        self.indices.clear()
        self.low_links.clear()
        self.on_stack.clear()
        self.stack.clear()
        self.sccs.clear()

        for root in self.graph.nodes:
            if root in self.indices:
                continue

            call_stack: list[tuple[NodeId, list[NodeId], int]] = []
            self.indices[root] = self.index
            self.low_links[root] = self.index
            self.index += 1
            self.stack.append(root)
            self.on_stack[root] = True
            call_stack.append((root, self.graph.get_dependencies(root), 0))

            while call_stack:
                node, neighbors, idx = call_stack[-1]
                if idx < len(neighbors):
                    call_stack[-1] = (node, neighbors, idx + 1)
                    neighbor = neighbors[idx]
                    if neighbor not in self.indices:
                        self.indices[neighbor] = self.index
                        self.low_links[neighbor] = self.index
                        self.index += 1
                        self.stack.append(neighbor)
                        self.on_stack[neighbor] = True
                        call_stack.append(
                            (neighbor, self.graph.get_dependencies(neighbor), 0)
                        )
                    elif self.on_stack.get(neighbor, False):
                        self.low_links[node] = min(
                            self.low_links[node], self.indices[neighbor]
                        )
                else:
                    call_stack.pop()
                    if call_stack:
                        parent = call_stack[-1][0]
                        self.low_links[parent] = min(
                            self.low_links[parent], self.low_links[node]
                        )

                    if self.low_links[node] == self.indices[node]:
                        current_scc: list[NodeId] = []
                        while True:
                            w = self.stack.pop()
                            self.on_stack[w] = False
                            current_scc.append(w)
                            if w == node:
                                break
                        self.sccs.append(current_scc)

        return self.sccs


def condense_dag(
    graph: DependencyGraph,
) -> tuple[DependencyGraph, dict[NodeId, int], list[CondensedNode]]:
    """Condense all Strongly Connected Components into an acyclic quotient DAG."""
    tarjan = TarjanSCC(graph)
    sccs = tarjan.compute_sccs()

    node_to_comp: dict[NodeId, int] = {}
    condensed_nodes: list[CondensedNode] = []
    condensed_graph = DependencyGraph()

    for comp_id, members in enumerate(sccs):
        is_cyclic = len(members) > 1
        if not is_cyclic and members:
            single = members[0]
            if single in graph.get_dependencies(single):
                is_cyclic = True

        cnode = CondensedNode(component_id=comp_id, members=members, is_cyclic=is_cyclic)
        condensed_nodes.append(cnode)

        comp_label = f"SCC-{comp_id}:" + ",".join(str(m) for m in members[:3])
        condensed_graph.add_node(
            comp_id, label=comp_label, members=members, is_cyclic=is_cyclic
        )

        for m in members:
            node_to_comp[m] = comp_id

    for source in graph.nodes:
        source_comp = node_to_comp[source]
        for target in graph.get_dependencies(source):
            target_comp = node_to_comp[target]
            if source_comp != target_comp:
                condensed_graph.add_edge(source_comp, target_comp)

    return condensed_graph, node_to_comp, condensed_nodes
