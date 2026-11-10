"""Unit tests for the pure algorithmic graph engine."""

import pytest

from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius, compute_graph_metrics
from app.graph.components import TarjanSCC, condense_dag
from app.graph.cycle_detection import detect_cycles
from app.graph.topological import topological_sort
from app.graph.traversal import (
    bfs_traversal,
    dfs_traversal,
    find_all_paths,
    find_shortest_path,
)


@pytest.fixture
def linear_graph() -> DependencyGraph:
    """Linear graph: A -> B -> C -> D"""
    g = DependencyGraph()
    g.add_node("A", name="pkg-a")
    g.add_node("B", name="pkg-b")
    g.add_node("C", name="pkg-c")
    g.add_node("D", name="pkg-d")

    g.add_edge("A", "B")
    g.add_edge("B", "C")
    g.add_edge("C", "D")
    return g


@pytest.fixture
def diamond_graph() -> DependencyGraph:
    r"""Diamond graph:
         A
        / \
       B   C
        \ /
         D
    """
    g = DependencyGraph()
    for name in ["A", "B", "C", "D"]:
        g.add_node(name, name=f"pkg-{name.lower()}")
    g.add_edge("A", "B")
    g.add_edge("A", "C")
    g.add_edge("B", "D")
    g.add_edge("C", "D")
    return g


@pytest.fixture
def cyclic_graph() -> DependencyGraph:
    """Cyclic graph:
       A -> B -> C -> A (cycle)
       C -> D (downstream dependency)
    """
    g = DependencyGraph()
    for name in ["A", "B", "C", "D"]:
        g.add_node(name, name=f"pkg-{name.lower()}")
    g.add_edge("A", "B")
    g.add_edge("B", "C")
    g.add_edge("C", "A")  # Back-edge forming cycle
    g.add_edge("C", "D")
    return g


class TestGraphRepresentation:
    def test_node_and_edge_addition(self, linear_graph):
        assert linear_graph.node_count() == 4
        assert linear_graph.edge_count() == 3
        assert linear_graph.get_dependencies("A") == ["B"]
        assert linear_graph.get_dependents("B") == ["A"]
        assert linear_graph.out_degree("A") == 1
        assert linear_graph.in_degree("A") == 0
        assert linear_graph.in_degree("D") == 1

    def test_subgraph_extraction(self, diamond_graph):
        sub = diamond_graph.subgraph({"A", "B", "D"})
        assert sub.node_count() == 3
        assert sub.edge_count() == 2
        assert "C" not in sub.nodes


class TestTraversalAlgorithms:
    def test_bfs_forward(self, linear_graph):
        res = bfs_traversal(linear_graph, "A", max_depth=None, reverse=False)
        assert res["visited_nodes"] == ["A", "B", "C", "D"]
        assert res["node_depths"] == {"A": 0, "B": 1, "C": 2, "D": 3}
        assert res["max_reached_depth"] == 3

    def test_bfs_depth_bounded(self, linear_graph):
        res = bfs_traversal(linear_graph, "A", max_depth=2, reverse=False)
        assert res["visited_nodes"] == ["A", "B", "C"]
        assert "D" not in res["visited_nodes"]

    def test_bfs_reverse(self, linear_graph):
        res = bfs_traversal(linear_graph, "D", reverse=True)
        assert res["visited_nodes"] == ["D", "C", "B", "A"]
        assert res["node_depths"] == {"D": 0, "C": 1, "B": 2, "A": 3}

    def test_dfs_order(self, diamond_graph):
        visited = dfs_traversal(diamond_graph, "A")
        assert len(visited) == 4
        assert visited[0] == "A"
        assert set(visited) == {"A", "B", "C", "D"}

    def test_shortest_path(self, diamond_graph):
        path = find_shortest_path(diamond_graph, "A", "D")
        assert path in (["A", "B", "D"], ["A", "C", "D"])
        assert len(path) == 3

    def test_shortest_path_unreachable(self, linear_graph):
        path = find_shortest_path(linear_graph, "D", "A")
        assert path is None

    def test_all_paths(self, diamond_graph):
        paths = find_all_paths(diamond_graph, "A", "D")
        assert len(paths) == 2
        assert ["A", "B", "D"] in paths
        assert ["A", "C", "D"] in paths


class TestCycleDetection:
    def test_acyclic_graph_has_no_cycles(self, linear_graph, diamond_graph):
        has_c1, cycles1 = detect_cycles(linear_graph)
        assert not has_c1
        assert len(cycles1) == 0

        has_c2, cycles2 = detect_cycles(diamond_graph)
        assert not has_c2
        assert len(cycles2) == 0

    def test_detects_circular_loop(self, cyclic_graph):
        has_c, cycles = detect_cycles(cyclic_graph)
        assert has_c
        assert len(cycles) == 1
        cycle = cycles[0]
        # Must start and end at the same node
        assert cycle[0] == cycle[-1]
        assert set(cycle[:-1]) == {"A", "B", "C"}


class TestComponentsAndCondensation:
    def test_tarjan_scc_on_cyclic_graph(self, cyclic_graph):
        tarjan = TarjanSCC(cyclic_graph)
        sccs = tarjan.compute_sccs()
        # Should have {A, B, C} as one component and {D} as another
        component_sets = [set(c) for c in sccs]
        assert {"A", "B", "C"} in component_sets
        assert {"D"} in component_sets

    def test_condense_dag(self, cyclic_graph):
        condensed_g, node_to_comp, c_nodes = condense_dag(cyclic_graph)
        # Condensed graph must be acyclic!
        has_c, _ = detect_cycles(condensed_g)
        assert not has_c
        assert condensed_g.node_count() == 2
        # Verify cyclic component is flagged
        cyclic_cnodes = [cn for cn in c_nodes if cn.is_cyclic]
        assert len(cyclic_cnodes) == 1
        assert set(cyclic_cnodes[0].members) == {"A", "B", "C"}


class TestTopologicalSort:
    def test_topological_sort_acyclic(self, linear_graph):
        is_acyclic, order = topological_sort(linear_graph)
        assert is_acyclic
        assert order == ["A", "B", "C", "D"]

    def test_topological_sort_cyclic_fallback(self, cyclic_graph):
        is_acyclic, condensed_order = topological_sort(cyclic_graph)
        assert not is_acyclic
        # Should return topological ordering of components
        assert len(condensed_order) == 2


class TestBlastRadius:
    def test_blast_radius_diamond(self, diamond_graph):
        # D is at the bottom of the diamond. If D is compromised, what breaks?
        # A, B, C all depend on D!
        res = calculate_blast_radius(diamond_graph, "D")
        assert res.package_id == "D"
        assert res.total_affected_packages == 3
        assert res.direct_dependents_count == 2  # B and C
        assert res.transitive_dependents_count == 1  # A
        assert res.max_depth == 2
        assert "B" in res.paths_to_root
        assert "A" in res.paths_to_root

    def test_blast_radius_leaf_node(self, linear_graph):
        # A is a root package, nothing depends on A
        res = calculate_blast_radius(linear_graph, "A")
        assert res.total_affected_packages == 0
        assert res.direct_dependents_count == 0

    def test_centrality_metrics(self, diamond_graph):
        metrics = compute_graph_metrics(diamond_graph)
        assert metrics["total_nodes"] == 4
        assert metrics["total_edges"] == 4
        assert metrics["highest_dependents_count"] == 2  # D has 2 direct dependents
