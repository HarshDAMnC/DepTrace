"""Graph traversal algorithms: cycle-safe BFS, DFS, and path finders."""

from __future__ import annotations

from collections import deque
from typing import Any

from app.graph.adjacency_list import DependencyGraph, NodeId


def bfs_traversal(
    graph: DependencyGraph,
    start_node: NodeId,
    max_depth: int | None = None,
    reverse: bool = False,
) -> dict[str, Any]:
    """Execute cycle-safe Breadth-First Search from start_node.

    Parameters
    ----------
    graph:
        The DependencyGraph to traverse.
    start_node:
        Root of traversal.
    max_depth:
        Maximum hops to explore (None for unbounded).
    reverse:
        False for forward traversal (dependencies).
        True for reverse traversal (dependents = blast radius).

    Returns
    -------
    dict with:
        - visited_nodes: list of NodeIds in visit order
        - node_depths: dict[NodeId, int]
        - levels: dict[int, list[NodeId]] (grouped by hop distance)
        - max_reached_depth: int
    """
    if start_node not in graph.nodes:
        return {
            "visited_nodes": [],
            "node_depths": {},
            "levels": {},
            "max_reached_depth": 0,
        }

    visited: set[NodeId] = {start_node}
    queue: deque[tuple[NodeId, int]] = deque([(start_node, 0)])

    visited_nodes: list[NodeId] = [start_node]
    node_depths: dict[NodeId, int] = {start_node: 0}
    levels: dict[int, list[NodeId]] = {0: [start_node]}
    max_reached_depth = 0

    while queue:
        current, depth = queue.popleft()

        if max_depth is not None and depth >= max_depth:
            continue

        neighbors = (
            graph.get_dependents(current) if reverse else graph.get_dependencies(current)
        )

        for neighbor in neighbors:
            if neighbor not in visited:
                visited.add(neighbor)
                next_depth = depth + 1
                queue.append((neighbor, next_depth))

                visited_nodes.append(neighbor)
                node_depths[neighbor] = next_depth
                levels.setdefault(next_depth, []).append(neighbor)
                if next_depth > max_reached_depth:
                    max_reached_depth = next_depth

    return {
        "visited_nodes": visited_nodes,
        "node_depths": node_depths,
        "levels": levels,
        "max_reached_depth": max_reached_depth,
    }


def dfs_traversal(
    graph: DependencyGraph,
    start_node: NodeId,
    max_depth: int | None = None,
    reverse: bool = False,
) -> list[NodeId]:
    """Execute cycle-safe Depth-First Search from start_node."""
    if start_node not in graph.nodes:
        return []

    visited: set[NodeId] = set()
    order: list[NodeId] = []

    def _dfs(current: NodeId, depth: int) -> None:
        visited.add(current)
        order.append(current)

        if max_depth is not None and depth >= max_depth:
            return

        neighbors = (
            graph.get_dependents(current) if reverse else graph.get_dependencies(current)
        )
        for neighbor in neighbors:
            if neighbor not in visited:
                _dfs(neighbor, depth + 1)

    _dfs(start_node, 0)
    return order


def find_shortest_path(
    graph: DependencyGraph,
    source: NodeId,
    target: NodeId,
    reverse: bool = False,
) -> list[NodeId] | None:
    """Find the shortest unweighted path from source to target using BFS.

    Returns list of NodeIds [source, ..., target], or None if unreachable.
    """
    if source not in graph.nodes or target not in graph.nodes:
        return None
    if source == target:
        return [source]

    queue: deque[NodeId] = deque([source])
    parent: dict[NodeId, NodeId | None] = {source: None}

    while queue:
        current = queue.popleft()
        if current == target:
            # Reconstruct path
            path: list[NodeId] = []
            curr: NodeId | None = target
            while curr is not None:
                path.append(curr)
                curr = parent[curr]
            path.reverse()
            return path

        neighbors = (
            graph.get_dependents(current) if reverse else graph.get_dependencies(current)
        )
        for neighbor in neighbors:
            if neighbor not in parent:
                parent[neighbor] = current
                queue.append(neighbor)

    return None


def find_all_paths(
    graph: DependencyGraph,
    source: NodeId,
    target: NodeId,
    max_depth: int = 10,
    reverse: bool = False,
) -> list[list[NodeId]]:
    """Enumerate all simple paths from source to target up to max_depth."""
    if source not in graph.nodes or target not in graph.nodes:
        return []

    results: list[list[NodeId]] = []

    def _dfs(current: NodeId, path: list[NodeId], visited: set[NodeId]) -> None:
        if len(path) - 1 > max_depth:
            return
        if current == target:
            results.append(list(path))
            return

        neighbors = (
            graph.get_dependents(current) if reverse else graph.get_dependencies(current)
        )
        for neighbor in neighbors:
            if neighbor not in visited:
                visited.add(neighbor)
                path.append(neighbor)
                _dfs(neighbor, path, visited)
                path.pop()
                visited.remove(neighbor)

    _dfs(source, [source], {source})
    return results
