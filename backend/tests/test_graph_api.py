"""Tests for Graph API endpoints."""

import uuid
import pytest


class TestGraphAPI:
    """Tests for /api/v1/graph/* endpoints."""

    @pytest.mark.asyncio
    async def test_get_package_graph_not_found(self, client):
        fake_id = uuid.uuid4()
        response = await client.get(f"/api/v1/graph/package/{fake_id}")
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_get_package_graph_success(self, client, sample_dependency_graph):
        pkg_app = sample_dependency_graph["app"]
        ver_app = sample_dependency_graph["ver_app"]
        response = await client.get(f"/api/v1/graph/package/{pkg_app.id}")
        assert response.status_code == 200
        data = response.json()
        assert data["root_package_id"] == str(ver_app.id)
        assert data["total_nodes"] >= 3
        assert data["total_edges"] >= 2
        assert not data["has_cycles"]

    @pytest.mark.asyncio
    async def test_get_dependencies_graph(self, client, sample_dependency_graph):
        pkg_app = sample_dependency_graph["app"]
        response = await client.get(f"/api/v1/graph/dependencies/{pkg_app.id}")
        assert response.status_code == 200
        data = response.json()
        # Dependencies of app are service and core
        node_names = [n["name"] for n in data["nodes"]]
        assert "app-pkg" in node_names
        assert "service-pkg" in node_names
        assert "core-pkg" in node_names

    @pytest.mark.asyncio
    async def test_get_dependents_graph(self, client, sample_dependency_graph):
        pkg_core = sample_dependency_graph["core"]
        response = await client.get(f"/api/v1/graph/dependents/{pkg_core.id}")
        assert response.status_code == 200
        data = response.json()
        # Dependents of core are service and app
        node_names = [n["name"] for n in data["nodes"]]
        assert "core-pkg" in node_names
        assert "service-pkg" in node_names
        assert "app-pkg" in node_names

    @pytest.mark.asyncio
    async def test_topology_includes_nodes_and_edges(self, client, sample_dependency_graph):
        response = await client.get("/api/v1/graph/topology?ecosystem=pypi")
        assert response.status_code == 200
        data = response.json()
        assert data["total_nodes"] == 3
        assert data["total_edges"] == 2
        assert len(data["edges"]) == 2

    @pytest.mark.asyncio
    async def test_blast_radius_endpoint_bfs_and_cte(self, client, sample_dependency_graph, analyst_headers):
        ver_core = sample_dependency_graph["ver_core"]
        for algo in ("bfs", "cte"):
            response = await client.get(
                f"/api/v1/graph/blast-radius/{ver_core.id}?algorithm={algo}",
                headers=analyst_headers,
            )
            assert response.status_code == 200
            data = response.json()
            assert data["package_id"] == str(ver_core.id)
            assert data["package_name"] == "core-pkg"
            assert data["package_version"] == "1.0.0"
            assert data["algorithm"] == algo
            assert data["total_affected_packages"] == 2
            assert data["direct_dependents_count"] == 1  # service-pkg@1.0.0
            assert data["transitive_dependents_count"] == 1  # app-pkg@1.0.0
            assert data["max_depth"] == 2

    @pytest.mark.asyncio
    async def test_blast_radius_rbac_enforced(self, client, sample_dependency_graph, user_headers):
        pkg_core = sample_dependency_graph["core"]
        unauth = await client.get(f"/api/v1/graph/blast-radius/{pkg_core.id}")
        assert unauth.status_code == 401
        forbidden = await client.get(f"/api/v1/graph/blast-radius/{pkg_core.id}", headers=user_headers)
        assert forbidden.status_code == 403

    @pytest.mark.asyncio
    async def test_simulate_custom_blast_radius(self, client, analyst_headers):
        response = await client.post(
            "/api/v1/graph/simulate-custom",
            headers=analyst_headers,
            json={
                "target_package": "custom-core",
                "edges": [
                    {"source": "svc-a", "target": "custom-core"},
                    {"source": "svc-b", "target": "svc-a"},
                ],
                "include_ecosystem_graph": False,
                "max_depth": 5,
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["package_name"] == "custom-core"
        assert data["direct_dependents_count"] == 1
        assert data["transitive_dependents_count"] == 1
        assert data["total_affected_packages"] == 2

    @pytest.mark.asyncio
    async def test_path_endpoint_reachable(self, client, sample_dependency_graph):
        pkg_app = sample_dependency_graph["app"]
        pkg_core = sample_dependency_graph["core"]
        response = await client.get(f"/api/v1/graph/path?source_id={pkg_app.id}&target_id={pkg_core.id}")
        assert response.status_code == 200
        data = response.json()
        assert data["path_found"]
        assert data["distance"] == 2
        node_names = [n["name"] for n in data["path_nodes"]]
        assert node_names == ["app-pkg", "service-pkg", "core-pkg"]

    @pytest.mark.asyncio
    async def test_path_endpoint_unreachable(self, client, sample_dependency_graph):
        pkg_app = sample_dependency_graph["app"]
        pkg_core = sample_dependency_graph["core"]
        # In reverse direction (core doesn't depend on app)
        response = await client.get(f"/api/v1/graph/path?source_id={pkg_core.id}&target_id={pkg_app.id}")
        assert response.status_code == 200
        data = response.json()
        assert not data["path_found"]
        assert data["distance"] == 0

    @pytest.mark.asyncio
    async def test_cycles_endpoint(self, client, sample_dependency_graph):
        response = await client.get("/api/v1/graph/cycles")
        assert response.status_code == 200
        data = response.json()
        assert not data["has_cycles"]
        assert data["cycle_count"] == 0

    @pytest.mark.asyncio
    async def test_compare_traversal_endpoint(self, client, sample_dependency_graph, analyst_headers):
        ver_core = sample_dependency_graph["ver_core"]
        response = await client.get(
            f"/api/v1/graph/compare-traversal/{ver_core.id}",
            headers=analyst_headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert data["package_id"] == str(ver_core.id)
        assert data["package_name"] == "core-pkg@1.0.0"
        assert "graph_build_ms" in data
        assert "python_duration_ms" in data
        assert "sql_duration_ms" in data
        assert data["results_match"]
