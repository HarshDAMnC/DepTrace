"""Iterative cycle-safe graph traversal algorithms: BFS, DFS, and path finders."""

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
    """Execute cycle-safe Breadth-First Search from start_node in O(V + E).

    Records `parents` so shortest paths can be reconstructed in O(depth)
    without executing secondary graph searches.
    """
    if start_node not in graph.nodes:
        return {
            "visited_nodes": [],
            "node_depths": {},
            "levels": {},
            "parents": {},
            "max_reached_depth": 0,
        }

    visited: set[NodeId] = {start_node}
    queue: deque[tuple[NodeId, int]] = deque([(start_node, 0)])

    visited_nodes: list[NodeId] = [start_node]
    node_depths: dict[NodeId, int] = {start_node: 0}
    levels: dict[int, list[NodeId]] = {0: [start_node]}
    parents: dict[NodeId, NodeId | None] = {start_node: None}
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
                parents[neighbor] = current
                levels.setdefault(next_depth, []).append(neighbor)
                if next_depth > max_reached_depth:
                    max_reached_depth = next_depth

    return {
        "visited_nodes": visited_nodes,
        "node_depths": node_depths,
        "levels": levels,
        "parents": parents,
        "max_reached_depth": max_reached_depth,
    }


def reconstruct_path_from_parents(
    parents: dict[NodeId, NodeId | None],
    target: NodeId,
    reverse_direction: bool = False,
) -> list[NodeId]:
    """Reconstruct path from BFS start_node to target (or target back to start_node)."""
    if target not in parents:
        return []
    path: list[NodeId] = []
    curr: NodeId | None = target
    while curr is not None:
        path.append(curr)
        curr = parents.get(curr)
    if not reverse_direction:
        path.reverse()
    return path


def dfs_traversal(
    graph: DependencyGraph,
    start_node: NodeId,
    max_depth: int | None = None,
    reverse: bool = False,
) -> list[NodeId]:
    """Execute iterative cycle-safe Depth-First Search from start_node."""
    if start_node not in graph.nodes:
        return []

    visited: set[NodeId] = set()
    order: list[NodeId] = []
    stack: list[tuple[NodeId, int]] = [(start_node, 0)]

    while stack:
        current, depth = stack.pop()
        if current in visited:
            continue
        visited.add(current)
        order.append(current)

        if max_depth is not None and depth >= max_depth:
            continue

        neighbors = (
            graph.get_dependents(current) if reverse else graph.get_dependencies(current)
        )
        for neighbor in reversed(neighbors):
            if neighbor not in visited:
                stack.append((neighbor, depth + 1))

    return order


def find_shortest_path(
    graph: DependencyGraph,
    source: NodeId,
    target: NodeId,
    reverse: bool = False,
) -> list[NodeId] | None:
    """Find the shortest unweighted path from source to target using BFS."""
    if source not in graph.nodes or target not in graph.nodes:
        return None
    if source == target:
        return [source]

    queue: deque[NodeId] = deque([source])
    parent: dict[NodeId, NodeId | None] = {source: None}

    while queue:
        current = queue.popleft()
        if current == target:
            return reconstruct_path_from_parents(parent, target, reverse_direction=False)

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
    stack: list[tuple[NodeId, list[NodeId], set[NodeId]]] = [(source, [source], {source})]

    while stack:
        current, path, visited = stack.pop()
        if len(path) - 1 > max_depth:
            continue
        if current == target:
            results.append(path)
            continue

        neighbors = (
            graph.get_dependents(current) if reverse else graph.get_dependencies(current)
        )
        for neighbor in reversed(neighbors):
            if neighbor not in visited and len(path) <= max_depth:
                stack.append((neighbor, path + [neighbor], visited | {neighbor}))

    return results
