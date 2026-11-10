"""Tests for project upload, analysis, and graph endpoints."""

from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.ingestion.pypi_client import PyPIPackageInfo


@pytest.mark.asyncio
class TestProjectsAPI:
    """Project analysis and dependency health test suite."""

    @pytest.fixture(autouse=True)
    def mock_osv_batch(self):
        with patch(
            "app.services.project_service.OSVClient.query_batch",
            new=AsyncMock(return_value={}),
        ):
            yield

    async def test_analyze_manifest_text_clean(self, client: AsyncClient):
        mock_meta = PyPIPackageInfo(
            name="requests",
            summary="HTTP for Humans",
            description="Requests is an HTTP library",
            homepage_url="https://requests.readthedocs.io",
            repository_url="https://github.com/psf/requests",
            latest_version="2.32.3",
            versions={"2.32.3": {}},
        )

        with patch("app.services.project_service.PyPIClient.fetch_package_metadata", new=AsyncMock(return_value=mock_meta)):
            payload = {
                "project_name": "Test Clean Project",
                "manifest_filename": "requirements.txt",
                "manifest_content": "requests>=2.30.0",
                "ecosystem": "pypi",
            }
            resp = await client.post("/api/v1/projects/analyze-text", json=payload)
            assert resp.status_code == 201
            data = resp.json()
            assert data["name"] == "Test Clean Project"
            assert data["total_dependencies"] == 1
            assert data["broken_dependencies_count"] == 0
            assert data["health_score"] >= 80.0
            assert len(data["dependencies"]) == 1
            assert data["dependencies"][0]["package_name"] == "requests"
            assert not data["dependencies"][0]["is_broken"]

    async def test_analyze_manifest_text_broken_package(self, client: AsyncClient):
        with patch("app.services.project_service.PyPIClient.fetch_package_metadata", new=AsyncMock(side_effect=Exception("Not Found"))):
            payload = {
                "project_name": "Broken Project",
                "manifest_filename": "requirements.txt",
                "manifest_content": "unknown-nonexistent-package==1.0.0",
                "ecosystem": "pypi",
            }
            resp = await client.post("/api/v1/projects/analyze-text", json=payload)
            assert resp.status_code == 201
            data = resp.json()
            assert data["broken_dependencies_count"] == 1
            assert data["health_score"] < 100.0
            assert data["dependencies"][0]["is_broken"] is True
            assert "not found" in data["dependencies"][0]["broken_reason"].lower()

    async def test_get_project_graph(self, client: AsyncClient):
        mock_meta = PyPIPackageInfo(
            name="urllib3",
            summary="HTTP library",
            description="urllib3 description",
            homepage_url="https://urllib3.readthedocs.io",
            repository_url="https://github.com/urllib3/urllib3",
            latest_version="2.2.2",
            versions={"2.2.2": {}},
        )

        with patch("app.services.project_service.PyPIClient.fetch_package_metadata", new=AsyncMock(return_value=mock_meta)):
            payload = {
                "project_name": "Graph Test Project",
                "manifest_filename": "requirements.txt",
                "manifest_content": "urllib3>=2.0.0",
                "ecosystem": "pypi",
            }
            create_resp = await client.post("/api/v1/projects/analyze-text", json=payload)
            project_id = create_resp.json()["id"]

            graph_resp = await client.get(f"/api/v1/projects/{project_id}/graph")
            assert graph_resp.status_code == 200
            graph_data = graph_resp.json()
            assert "nodes" in graph_data
            assert "edges" in graph_data
            assert len(graph_data["nodes"]) >= 2  # Root + urllib3
            assert any(n["is_root"] for n in graph_data["nodes"])
            assert any(n["label"] == "urllib3" for n in graph_data["nodes"])

    async def test_upload_file_endpoint(self, client: AsyncClient):
        mock_meta = PyPIPackageInfo(
            name="click",
            summary="CLI tool",
            description="click description",
            homepage_url="https://palletsprojects.com/p/click/",
            repository_url="https://github.com/pallets/click",
            latest_version="8.1.7",
            versions={"8.1.7": {}},
        )

        with patch("app.services.project_service.PyPIClient.fetch_package_metadata", new=AsyncMock(return_value=mock_meta)):
            files = {"file": ("requirements.txt", b"click>=8.0.0\n", "text/plain")}
            data = {"project_name": "Uploaded Project", "ecosystem": "pypi"}

            resp = await client.post("/api/v1/projects/upload", data=data, files=files)
            assert resp.status_code == 201
            res_data = resp.json()
            assert res_data["name"] == "Uploaded Project"
            assert res_data["total_dependencies"] == 1
