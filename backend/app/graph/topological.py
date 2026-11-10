"""Topological sorting with fallback to condensed SCC DAGs for cyclic graphs."""

from __future__ import annotations

from collections import deque
from typing import Any

from app.graph.adjacency_list import DependencyGraph, NodeId
from app.graph.cycle_detection import detect_cycles
from app.graph.components import condense_dag, CondensedNode


def topological_sort(graph: DependencyGraph) -> tuple[bool, list[Any]]:
    """Perform topological sort on the dependency graph.

    With dependent → dependency:
        Order is: independent dependencies first, followed by downstream dependents.

    Returns
    -------
    tuple:
        (is_acyclic: bool, sorted_order: list[NodeId] or list[CondensedNode])
    If cyclic, condenses SCCs into a DAG and returns the topological order of CondensedNodes.
    """
    has_cycle, _ = detect_cycles(graph)

    if not has_cycle:
        # Standard Kahn's algorithm
        # In-degree here is number of incoming edges.
        # An incoming edge (A -> B) means B has in-degree 1.
        in_degrees: dict[NodeId, int] = {node: 0 for node in graph.nodes}
        for node in graph.nodes:
            for dep in graph.get_dependencies(node):
                in_degrees[dep] = in_degrees.get(dep, 0) + 1

        # Nodes with in-degree 0 (nothing depends on them; top-level root packages)
        queue: deque[NodeId] = deque([n for n, deg in in_degrees.items() if deg == 0])
        order: list[NodeId] = []

        while queue:
            node = queue.popleft()
            order.append(node)

            for dep in graph.get_dependencies(node):
                in_degrees[dep] -= 1
                if in_degrees[dep] == 0:
                    queue.append(dep)

        if len(order) == graph.node_count():
            return True, order

    # If cyclic or Kahn's didn't visit all nodes due to cycles:
    # Condense into an acyclic quotient DAG of SCCs
    condensed_g, _, condensed_nodes = condense_dag(graph)
    c_in_degrees: dict[Any, int] = {cid: 0 for cid in condensed_g.nodes}

    for cid in condensed_g.nodes:
        for dep_cid in condensed_g.get_dependencies(cid):
            c_in_degrees[dep_cid] = c_in_degrees.get(dep_cid, 0) + 1

    c_queue: deque[Any] = deque([cid for cid, deg in c_in_degrees.items() if deg == 0])
    c_order_ids: list[Any] = []

    while c_queue:
        cid = c_queue.popleft()
        c_order_ids.append(cid)
        for dep_cid in condensed_g.get_dependencies(cid):
            c_in_degrees[dep_cid] -= 1
            if c_in_degrees[dep_cid] == 0:
                c_queue.append(dep_cid)

    # Map back to CondensedNode objects
    node_map = {cn.component_id: cn for cn in condensed_nodes}
    condensed_order = [node_map[cid] for cid in c_order_ids if cid in node_map]
    return False, condensed_order
