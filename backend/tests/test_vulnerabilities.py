"""Tests for vulnerability querying and OSV integration."""

from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from app.integrations.osv_client import OSVClient, VulnerabilityRecord


@pytest.mark.asyncio
class TestVulnerabilitiesAPI:
    """Vulnerability querying test suite."""

    async def test_get_package_vulnerabilities(self, client: AsyncClient):
        mock_record = VulnerabilityRecord(
            vuln_id="GHSA-test-1234",
            package_name="urllib3",
            ecosystem="PyPI",
            summary="Test vulnerability summary",
            details="Detailed description",
            severity="HIGH",
            cvss_score=7.5,
            affected_versions=["1.26.4"],
            fixed_versions=["1.26.5"],
            references=["https://github.com/advisories/GHSA-test-1234"],
        )

        with patch.object(OSVClient, "get_vulnerabilities_for_package", new=AsyncMock(return_value=[mock_record])):
            resp = await client.get("/api/v1/vulnerabilities/package/urllib3?ecosystem=PyPI")
            assert resp.status_code == 200
            data = resp.json()
            assert data["package_name"] == "urllib3"
            assert data["vulnerabilities_count"] == 1
            assert data["vulnerabilities"][0]["vuln_id"] == "GHSA-test-1234"
            assert data["vulnerabilities"][0]["severity"] == "HIGH"

    async def test_scan_package_post(self, client: AsyncClient, user_headers, analyst_headers):
        forbidden = await client.post(
            "/api/v1/vulnerabilities/scan",
            json={"package_name": "clean-pkg", "ecosystem": "pypi"},
            headers=user_headers,
        )
        assert forbidden.status_code == 403

        with patch.object(OSVClient, "get_vulnerabilities_for_package", new=AsyncMock(return_value=[])):
            resp = await client.post(
                "/api/v1/vulnerabilities/scan",
                json={"package_name": "clean-pkg", "ecosystem": "pypi"},
                headers=analyst_headers,
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["vulnerabilities_count"] == 0
            assert len(data["vulnerabilities"]) == 0
