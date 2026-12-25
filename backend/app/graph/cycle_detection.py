"""Iterative cycle detection using 3-color Depth-First Search (recursion-limit safe)."""

from __future__ import annotations

from enum import Enum

from app.graph.adjacency_list import DependencyGraph, NodeId


class NodeColor(Enum):
    WHITE = 0  # Unvisited
    GRAY = 1   # Currently on active path
    BLACK = 2  # Completely explored


def detect_cycles(
    graph: DependencyGraph, max_cycles: int = 500
) -> tuple[bool, list[list[NodeId]]]:
    """Detect cycles in the dependency graph using iterative 3-color DFS.

    Iterative execution avoids Python recursion depth limits on deep graphs.
    Returns ``(has_cycle, list_of_cycle_paths)``.
    """
    colors: dict[NodeId, NodeColor] = {node: NodeColor.WHITE for node in graph.nodes}
    cycles: list[list[NodeId]] = []
    seen_cycle_signatures: set[tuple[NodeId, ...]] = set()

    for start_node in graph.nodes:
        if colors[start_node] != NodeColor.WHITE:
            continue

        colors[start_node] = NodeColor.GRAY
        path: list[NodeId] = [start_node]
        path_index: dict[NodeId, int] = {start_node: 0}
        # Stack items: [node, iterator_over_dependencies]
        stack: list[tuple[NodeId, list[NodeId], int]] = [
            (start_node, graph.get_dependencies(start_node), 0)
        ]

        while stack:
            node, neighbors, idx = stack[-1]
            if idx < len(neighbors):
                stack[-1] = (node, neighbors, idx + 1)
                neighbor = neighbors[idx]
                n_color = colors.get(neighbor, NodeColor.WHITE)

                if n_color == NodeColor.GRAY:
                    if neighbor in path_index:
                        start_idx = path_index[neighbor]
                        cycle_nodes = path[start_idx:] + [neighbor]
                        cycle_body = cycle_nodes[:-1]
                        min_idx = cycle_body.index(min(cycle_body, key=str))
                        normalized_sig = tuple(cycle_body[min_idx:] + cycle_body[:min_idx])
                        if normalized_sig not in seen_cycle_signatures:
                            seen_cycle_signatures.add(normalized_sig)
                            cycles.append(cycle_nodes)
                            if len(cycles) >= max_cycles:
                                return True, cycles
                elif n_color == NodeColor.WHITE:
                    colors[neighbor] = NodeColor.GRAY
                    path_index[neighbor] = len(path)
                    path.append(neighbor)
                    stack.append((neighbor, graph.get_dependencies(neighbor), 0))
            else:
                colors[node] = NodeColor.BLACK
                stack.pop()
                popped = path.pop()
                path_index.pop(popped, None)

    return len(cycles) > 0, cycles
