"""Tests for durable asynchronous ingestion API and PostgreSQL/SQLite worker."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.ingestion.pypi_client import (
    PackageNotFoundError,
    PyPIClientError,
    PyPIPackageInfo,
)
from app.repositories.graph_repository import GraphRepository
from app.repositories.ingestion_repository import IngestionRepository
from app.workers.ingestion_worker import process_one_job, recover_stale_jobs


def _session_factory(test_engine):
    return async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )


class TestStartIngestion:
    """Tests for POST /api/v1/ingestion/start (202 Accepted async queue)."""

    @pytest.mark.asyncio
    async def test_ingest_requires_admin_permission(
        self, client, user_headers, analyst_headers
    ):
        unauth = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "pypi"},
        )
        assert unauth.status_code == 401

        for hdrs in (user_headers, analyst_headers):
            forbidden = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "flask", "ecosystem": "pypi"},
                headers=hdrs,
            )
            assert forbidden.status_code == 403

    @pytest.mark.asyncio
    async def test_ingest_pypi_package_async_queue_and_worker(
        self, client, test_engine, admin_headers
    ):
        """API queues job with 202 Accepted; worker processes it to succeeded and bumps graph revision."""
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

        # 1. API immediately returns 202 Accepted in queued state
        resp = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "pypi", "max_depth": 0},
            headers=admin_headers,
        )
        assert resp.status_code == 202
        queued_data = resp.json()
        assert queued_data["status"] == "queued"
        assert queued_data["job_type"] == "pypi_package_ingest"
        job_id = queued_data["id"]

        # Duplicate active submission deduplicates to same job
        dup_resp = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "pypi", "max_depth": 0},
            headers=admin_headers,
        )
        assert dup_resp.status_code == 202
        assert dup_resp.json()["id"] == job_id

        # 2. Worker executes queued job
        factory = _session_factory(test_engine)
        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            return_value=mock_info,
        ):
            worked = await process_one_job(session_factory=factory)
        assert worked is True

        # 3. Poll job status
        job_resp = await client.get(
            f"/api/v1/ingestion/jobs/{job_id}", headers=admin_headers
        )
        assert job_resp.status_code == 200
        done_data = job_resp.json()
        assert done_data["status"] == "succeeded"
        assert done_data["attempts"] == 1
        assert done_data["result_summary"]["package_name"] == "flask"
        assert done_data["result_summary"]["versions_created"] == 2
        assert done_data["result_summary"]["graph_revision"] >= 1

        # Graph revision incremented in DB
        async with factory() as s:
            rev = await GraphRepository(s).get_graph_revision("pypi")
            assert rev >= 1

    @pytest.mark.asyncio
    async def test_ingest_package_not_found_permanent_failure(
        self, client, test_engine, admin_headers
    ):
        """Missing package marks job permanently failed without burning retries."""
        resp = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "no-such-pkg", "ecosystem": "pypi", "max_depth": 0},
            headers=admin_headers,
        )
        assert resp.status_code == 202
        job_id = resp.json()["id"]

        factory = _session_factory(test_engine)
        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            side_effect=PackageNotFoundError("Package 'no-such-pkg' not found"),
        ):
            await process_one_job(session_factory=factory)

        job_resp = await client.get(
            f"/api/v1/ingestion/jobs/{job_id}", headers=admin_headers
        )
        data = job_resp.json()
        assert data["status"] == "failed"
        assert data["attempts"] == 1
        assert "not found" in data["error_message"].lower()

    @pytest.mark.asyncio
    async def test_ingest_transient_error_retries_then_fails_at_max_attempts(
        self, client, test_engine, admin_headers
    ):
        """Transient PyPI errors move job to 'retrying' with backoff, then 'failed' at max_attempts."""
        resp = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flaky-pkg", "ecosystem": "pypi", "max_depth": 0},
            headers=admin_headers,
        )
        assert resp.status_code == 202
        job_id = uuid.UUID(resp.json()["id"])

        factory = _session_factory(test_engine)
        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            side_effect=PyPIClientError("Upstream 503"),
        ):
            # Attempt 1 -> retrying
            await process_one_job(session_factory=factory)
            async with factory() as s:
                j1 = await IngestionRepository(s).get_job(job_id)
                assert j1 is not None
                assert j1.status == "retrying"
                assert j1.attempts == 1
                assert j1.next_run_at is not None
                # Force readiness for test speed
                j1.next_run_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                await s.commit()

            # Attempt 2 -> retrying
            await process_one_job(session_factory=factory)
            async with factory() as s:
                j2 = await IngestionRepository(s).get_job(job_id)
                assert j2.status == "retrying"
                assert j2.attempts == 2
                j2.next_run_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                await s.commit()

            # Attempt 3 (max_attempts=3) -> failed
            await process_one_job(session_factory=factory)

        final_resp = await client.get(
            f"/api/v1/ingestion/jobs/{job_id}", headers=admin_headers
        )
        final_data = final_resp.json()
        assert final_data["status"] == "failed"
        assert final_data["attempts"] == 3
        assert "503" in final_data["error_message"]

    @pytest.mark.asyncio
    async def test_ingest_reingest_idempotent_after_completion(
        self, client, test_engine, admin_headers
    ):
        """Re-ingesting an already-ingested package skips existing versions without duplicates."""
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
        factory = _session_factory(test_engine)

        with patch(
            "app.services.ingestion_service.PyPIClient.fetch_package_metadata",
            new_callable=AsyncMock,
            return_value=mock_info,
        ):
            resp1 = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "idempotent-pkg", "ecosystem": "pypi", "max_depth": 0},
                headers=admin_headers,
            )
            assert resp1.status_code == 202
            job1_id = resp1.json()["id"]
            await process_one_job(session_factory=factory)

            job1 = (
                await client.get(f"/api/v1/ingestion/jobs/{job1_id}", headers=admin_headers)
            ).json()
            assert job1["status"] == "succeeded"
            assert job1["result_summary"]["versions_created"] == 1

            resp2 = await client.post(
                "/api/v1/ingestion/start",
                json={"package_name": "idempotent-pkg", "ecosystem": "pypi", "max_depth": 0},
                headers=admin_headers,
            )
            assert resp2.status_code == 202
            job2_id = resp2.json()["id"]
            await process_one_job(session_factory=factory)

            job2 = (
                await client.get(f"/api/v1/ingestion/jobs/{job2_id}", headers=admin_headers)
            ).json()
            assert job2["status"] == "succeeded"
            assert job2["result_summary"]["versions_skipped"] == 1
            assert job2["result_summary"]["versions_created"] == 0

    @pytest.mark.asyncio
    async def test_ingest_missing_package_name(self, client, admin_headers):
        response = await client.post(
            "/api/v1/ingestion/start",
            json={"ecosystem": "pypi"},
            headers=admin_headers,
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_ingest_invalid_ecosystem(self, client, admin_headers):
        response = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "flask", "ecosystem": "invalid"},
            headers=admin_headers,
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_ingest_npm_ecosystem_accepted(self, client, admin_headers):
        response = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "lodash", "ecosystem": "npm", "max_depth": 0},
            headers=admin_headers,
        )
        assert response.status_code == 202
        data = response.json()
        assert data["ecosystem"] == "npm"
        assert data["job_type"] == "npm_package_ingest"
        assert data["status"] == "queued"


class TestIngestionJobs:
    """Tests for ingestion job listing, cancellation, retry, and recovery."""

    @pytest.mark.asyncio
    async def test_get_job_not_found(self, client, analyst_headers):
        fake_id = uuid.uuid4()
        response = await client.get(
            f"/api/v1/ingestion/jobs/{fake_id}", headers=analyst_headers
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_list_jobs_empty(self, client, analyst_headers):
        response = await client.get("/api/v1/ingestion/jobs", headers=analyst_headers)
        assert response.status_code == 200
        data = response.json()
        assert data["items"] == []
        assert data["total"] == 0

    @pytest.mark.asyncio
    async def test_cancel_and_recover_stale_job(
        self, client, test_engine, analyst_headers, admin_headers
    ):
        resp = await client.post(
            "/api/v1/ingestion/start",
            json={"package_name": "cancel-me", "ecosystem": "pypi", "max_depth": 0},
            headers=admin_headers,
        )
        assert resp.status_code == 202
        job_id = resp.json()["id"]

        # Analyst cannot cancel (requires ingestion:manage)
        forbidden = await client.post(
            f"/api/v1/ingestion/jobs/{job_id}/cancel", headers=analyst_headers
        )
        assert forbidden.status_code == 403

        # Admin can cancel
        cancelled = await client.post(
            f"/api/v1/ingestion/jobs/{job_id}/cancel", headers=admin_headers
        )
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "cancelled"

        # Stale running job recovery after worker crash
        factory = _session_factory(test_engine)
        async with factory() as s:
            repo = IngestionRepository(s)
            stale_job = await repo.create_job(
                job_type="pypi_package_ingest",
                payload={"package_name": "crash-pkg", "ecosystem": "pypi"},
                ecosystem="pypi",
                package_name="crash-pkg",
                status="running",
                max_attempts=3,
            )
            stale_job.started_at = datetime.now(timezone.utc) - timedelta(minutes=30)
            await s.commit()
            stale_id = stale_job.id

        recovered = await recover_stale_jobs(session_factory=factory)
        assert recovered == 1

        async with factory() as s:
            restored = await IngestionRepository(s).get_job(stale_id)
            assert restored is not None
            assert restored.status == "retrying"
