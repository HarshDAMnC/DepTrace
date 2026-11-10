"""Cycle detection algorithms using 3-color Depth-First Search."""

from __future__ import annotations

from enum import Enum
from app.graph.adjacency_list import DependencyGraph, NodeId


class NodeColor(Enum):
    WHITE = 0  # Unvisited
    GRAY = 1   # Currently on the active recursion stack (exploring)
    BLACK = 2  # Completely processed (all descendants explored)


def detect_cycles(graph: DependencyGraph) -> tuple[bool, list[list[NodeId]]]:
    """Detect cycles in the dependency graph using 3-color DFS.

    Returns
    -------
    tuple:
        (has_cycle: bool, cycles: list of cycle paths [A, B, C, A])
    """
    colors: dict[NodeId, NodeColor] = {node: NodeColor.WHITE for node in graph.nodes}
    parent: dict[NodeId, NodeId | None] = {}
    cycles: list[list[NodeId]] = []
    seen_cycle_signatures: set[tuple[NodeId, ...]] = set()

    def _dfs(node: NodeId, path: list[NodeId]) -> None:
        colors[node] = NodeColor.GRAY

        for neighbor in graph.get_dependencies(node):
            if colors.get(neighbor) == NodeColor.GRAY:
                # Cycle detected! Back-edge to an ancestor currently on the recursion stack.
                if neighbor in path:
                    idx = path.index(neighbor)
                    cycle_nodes = path[idx:] + [neighbor]

                    # Canonical signature to deduplicate rotations of the same cycle
                    cycle_body = cycle_nodes[:-1]
                    min_idx = cycle_body.index(min(cycle_body, key=str))
                    normalized_sig = tuple(cycle_body[min_idx:] + cycle_body[:min_idx])

                    if normalized_sig not in seen_cycle_signatures:
                        seen_cycle_signatures.add(normalized_sig)
                        cycles.append(cycle_nodes)

            elif colors.get(neighbor) == NodeColor.WHITE:
                parent[neighbor] = node
                path.append(neighbor)
                _dfs(neighbor, path)
                path.pop()

        colors[node] = NodeColor.BLACK

    for start_node in graph.nodes:
        if colors[start_node] == NodeColor.WHITE:
            parent[start_node] = None
            _dfs(start_node, [start_node])

    has_cycle = len(cycles) > 0
    return has_cycle, cycles
