"""Tests for project upload, analysis, and graph endpoints."""

from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.ingestion.pypi_client import PyPIPackageInfo
from app.integrations.osv_client import OSVQueryResult


@pytest.mark.asyncio
class TestProjectsAPI:
    """Project analysis and dependency health test suite."""

    @pytest.fixture(autouse=True)
    def mock_osv_batch(self):
        async def _fake_batch(packages, ecosystem="PyPI"):
            res = {}
            for name, ver in packages:
                qr = OSVQueryResult(
                    package_name=name,
                    ecosystem=ecosystem,
                    version=ver,
                    vulnerabilities=[],
                    scan_complete=True,
                )
                res[f"{name.lower()}@{ver or ''}"] = qr
                res[name.lower()] = qr
            return res

        with patch(
            "app.services.project_service.OSVClient.query_batch_detailed",
            new=AsyncMock(side_effect=_fake_batch),
        ):
            yield

    async def test_analyze_manifest_text_clean(self, client: AsyncClient, user_headers):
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
            unauth = await client.post("/api/v1/projects/analyze-text", json=payload)
            assert unauth.status_code == 401

            resp = await client.post("/api/v1/projects/analyze-text", json=payload, headers=user_headers)
            assert resp.status_code == 201
            data = resp.json()
            assert data["name"] == "Test Clean Project"
            assert data["total_dependencies"] == 1
            assert data["broken_dependencies_count"] == 0
            assert data["health_score"] >= 80.0
            assert len(data["dependencies"]) == 1
            assert data["dependencies"][0]["package_name"] == "requests"
            assert not data["dependencies"][0]["is_broken"]

    async def test_analyze_manifest_text_broken_package(self, client: AsyncClient, user_headers):
        with patch("app.services.project_service.PyPIClient.fetch_package_metadata", new=AsyncMock(side_effect=Exception("Not Found"))):
            payload = {
                "project_name": "Broken Project",
                "manifest_filename": "requirements.txt",
                "manifest_content": "unknown-nonexistent-package==1.0.0",
                "ecosystem": "pypi",
            }
            resp = await client.post("/api/v1/projects/analyze-text", json=payload, headers=user_headers)
            assert resp.status_code == 201
            data = resp.json()
            assert data["broken_dependencies_count"] == 1
            assert data["health_score"] < 100.0
            assert data["dependencies"][0]["is_broken"] is True
            assert "not found" in data["dependencies"][0]["broken_reason"].lower()

    async def test_get_project_graph_and_ownership_isolation(
        self, client: AsyncClient, sample_dependency_graph, user_headers, other_user_headers, analyst_headers
    ):
        payload = {
            "project_name": "Graph Test Project",
            "manifest_filename": "requirements.txt",
            "manifest_content": "app-pkg>=1.0.0",
            "ecosystem": "pypi",
        }
        create_resp = await client.post("/api/v1/projects/analyze-text", json=payload, headers=user_headers)
        assert create_resp.status_code == 201
        project_id = create_resp.json()["id"]

        # Owner can read project graph (includes transitive edges app-pkg@1.0.0 -> service-pkg@1.0.0 -> core-pkg@1.0.0)
        graph_resp = await client.get(f"/api/v1/projects/{project_id}/graph", headers=user_headers)
        assert graph_resp.status_code == 200
        graph_data = graph_resp.json()
        assert len(graph_data["nodes"]) >= 4  # Root + app-pkg + service-pkg + core-pkg
        assert any(n["is_root"] for n in graph_data["nodes"])
        assert any(n["package_name"] == "core-pkg" and n["version"] == "1.0.0" for n in graph_data["nodes"])

        # Another standard user or analyst cannot read or delete owner's private project
        forbidden_read = await client.get(f"/api/v1/projects/{project_id}", headers=other_user_headers)
        assert forbidden_read.status_code == 403
        forbidden_del = await client.delete(f"/api/v1/projects/{project_id}", headers=other_user_headers)
        assert forbidden_del.status_code == 403
        analyst_read = await client.get(f"/api/v1/projects/{project_id}", headers=analyst_headers)
        assert analyst_read.status_code == 403

        # Owner can generate AI explanation & remediation report (deterministic fallback without AI_API_KEY)
        ai_resp = await client.get(f"/api/v1/projects/{project_id}/ai-report", headers=user_headers)
        assert ai_resp.status_code == 200
        ai_data = ai_resp.json()
        assert ai_data["is_ai_generated"] is False
        assert ai_data["report_source"] == "deterministic_fallback"
        assert "project_summary" in ai_data
        assert len(ai_data["evidence_catalog"]) >= 1

    async def test_upload_file_endpoint(self, client: AsyncClient, user_headers):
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

            resp = await client.post("/api/v1/projects/upload", data=data, files=files, headers=user_headers)
            assert resp.status_code == 201
            res_data = resp.json()
            assert res_data["name"] == "Uploaded Project"
            assert res_data["total_dependencies"] == 1
