"""Tests for ingestion API endpoints."""

import uuid
from unittest.mock import AsyncMock, patch

import pytest

from app.ingestion.pypi_client import PackageNotFoundError, PyPIPackageInfo


class TestStartIngestion:
    """Tests for POST /api/v1/ingestion/start"""

    @pytest.mark.asyncio
    async def test_ingest_requires_analyst_role(self, client, user_headers):
        unauth = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "pypi"},
        )
        assert unauth.status_code == 401
        forbidden = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "pypi"},
            headers=user_headers,
        )
        assert forbidden.status_code == 403

    @pytest.mark.asyncio
    async def test_ingest_pypi_package_success(self, client, analyst_headers):
        """Test successful PyPI package ingestion."""
        mock_info = PyPIPackageInfo(
            name="flask",
            summary="A web framework",
            description="Flask is...",
            homepage_url="https://flask.palletsprojects.com",
            repository_url="https://github.com/pallets/flask",
            latest_version="3.1.0",
            versions={
                "3.0.0": {
                    "release_date": "2024-09-30T10:00:00Z",
                    "requires_dist": None,
                    "metadata": {"python_requires": ">=3.9"},
                },
                "3.1.0": {
                    "release_date": "2025-02-14T10:00:00Z",
                    "requires_dist": None,
                    "metadata": {"python_requires": ">=3.9"},
                },
            },
        )

        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            return_value=mock_info,
        ):
            response = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "flask", "ecosystem": "pypi"},
                headers=analyst_headers,
            )

        assert response.status_code == 201
        data = response.json()
        assert data["status"] == "completed"
        assert data["job_type"] == "pypi_package_ingest"
        assert data["result_summary"]["package_name"] == "flask"
        assert data["result_summary"]["versions_created"] == 2

    @pytest.mark.asyncio
    async def test_ingest_package_not_found(self, client, analyst_headers):
        """Test ingestion of non-existent package."""
        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            side_effect=PackageNotFoundError("Package 'no-such-pkg' not found"),
        ):
            response = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "no-such-pkg", "ecosystem": "pypi"},
                headers=analyst_headers,
            )

        assert response.status_code == 201
        data = response.json()
        assert data["status"] == "failed"
        assert "not found" in data["error_message"].lower()

    @pytest.mark.asyncio
    async def test_ingest_duplicate_idempotent(self, client, analyst_headers):
        """Test that re-ingesting same package is idempotent (no duplicate records)."""
        mock_info = PyPIPackageInfo(
            name="idempotent-pkg",
            summary="Test",
            description=None,
            homepage_url=None,
            repository_url=None,
            latest_version="1.0.0",
            versions={
                "1.0.0": {"release_date": None, "requires_dist": None, "metadata": {}},
            },
        )

        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            return_value=mock_info,
        ):
            # First ingestion
            resp1 = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "idempotent-pkg", "ecosystem": "pypi"},
                headers=analyst_headers,
            )
            assert resp1.status_code == 201
            data1 = resp1.json()
            assert data1["result_summary"]["versions_created"] == 1

            # Second ingestion — should skip existing versions
            resp2 = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "idempotent-pkg", "ecosystem": "pypi"},
                headers=analyst_headers,
            )
            assert resp2.status_code == 201
            data2 = resp2.json()
            assert data2["result_summary"]["versions_skipped"] == 1
            assert data2["result_summary"]["versions_created"] == 0

    @pytest.mark.asyncio
    async def test_ingest_missing_package_name(self, client, analyst_headers):
        """Test validation: missing package_name."""
        response = await client.post(
            "/api/v1/ingestion/start",
            json={"ecosystem": "pypi"},
            headers=analyst_headers,
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_ingest_invalid_ecosystem(self, client, analyst_headers):
        """Test validation: invalid ecosystem."""
        response = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "invalid"},
            headers=analyst_headers,
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_ingest_unsupported_ecosystem(self, client, analyst_headers):
        """Test ingestion for not-yet-supported ecosystem."""
        response = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "lodash", "ecosystem": "npm"},
            headers=analyst_headers,
        )
        assert response.status_code == 400


class TestIngestionJobs:
    """Tests for ingestion job endpoints."""

    @pytest.mark.asyncio
    async def test_get_job_not_found(self, client, analyst_headers):
        """Test getting a non-existent job."""
        fake_id = uuid.uuid4()
        response = await client.get(f"/api/v1/ingestion/jobs/{fake_id}", headers=analyst_headers)
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_list_jobs_empty(self, client, analyst_headers):
        """Test listing jobs when none exist."""
        response = await client.get("/api/v1/ingestion/jobs", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert data["items"] == []
        assert data["total"] == 0

    @pytest.mark.asyncio
    async def test_list_jobs_after_ingestion(self, client, analyst_headers):
        """Test that ingestion creates a trackable job."""
        mock_info = PyPIPackageInfo(
            name="job-tracking-pkg",
            summary="Test",
            description=None,
            homepage_url=None,
            repository_url=None,
            latest_version="1.0.0",
            versions={
                "1.0.0": {"release_date": None, "requires_dist": None, "metadata": {}}
            },
        )

        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            return_value=mock_info,
        ):
            ingest_resp = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "job-tracking-pkg", "ecosystem": "pypi"},
                headers=analyst_headers,
            )

        job_id = ingest_resp.json()["id"]

        # Verify the job can be retrieved
        response = await client.get(f"/api/v1/ingestion/jobs/{job_id}", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert data["id"] == job_id
        assert data["status"] == "completed"

        # Verify it appears in the job list
        list_response = await client.get("/api/v1/ingestion/jobs", headers=analyst_headers)
        assert list_response.status_code == 200
        list_data = list_response.json()
        assert list_data["total"] >= 1
