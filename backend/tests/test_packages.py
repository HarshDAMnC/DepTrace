"""Tests for package API endpoints."""

import uuid
import pytest


class TestPackageSearch:
    """Tests for GET /api/v1/packages/search"""

    @pytest.mark.asyncio
    async def test_search_empty_database(self, client):
        """Test search with no packages in database."""
        response = await client.get("/api/v1/packages/search")
        assert response.status_code == 200
        data = response.json()
        assert data["items"] == []
        assert data["total"] == 0

    @pytest.mark.asyncio
    async def test_search_with_results(self, client, sample_package):
        """Test search returns matching packages."""
        response = await client.get("/api/v1/packages/search?query=fastapi")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1
        assert any(item["name"] == "fastapi" for item in data["items"])

    @pytest.mark.asyncio
    async def test_search_no_match(self, client, sample_package):
        """Test search with no matching packages."""
        response = await client.get(
            "/api/v1/packages/search?query=nonexistent-xyz-package"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 0
        assert data["items"] == []

    @pytest.mark.asyncio
    async def test_search_ecosystem_filter(self, client, sample_package):
        """Test search with ecosystem filter."""
        response = await client.get("/api/v1/packages/search?ecosystem=pypi")
        assert response.status_code == 200
        data = response.json()
        for item in data["items"]:
            assert item["ecosystem"] == "pypi"

    @pytest.mark.asyncio
    async def test_search_pagination(self, client, sample_package):
        """Test search pagination parameters."""
        response = await client.get("/api/v1/packages/search?page=1&page_size=5")
        assert response.status_code == 200
        data = response.json()
        assert data["page"] == 1
        assert data["page_size"] == 5

    @pytest.mark.asyncio
    async def test_search_invalid_ecosystem(self, client):
        """Test search with invalid ecosystem filter."""
        response = await client.get("/api/v1/packages/search?ecosystem=invalid")
        assert response.status_code == 422


class TestPackageDetail:
    """Tests for GET /api/v1/packages/{package_id}"""

    @pytest.mark.asyncio
    async def test_get_package_found(self, client, sample_package):
        """Test getting an existing package."""
        response = await client.get(f"/api/v1/packages/{sample_package.id}")
        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "fastapi"
        assert data["ecosystem"] == "pypi"

    @pytest.mark.asyncio
    async def test_get_package_not_found(self, client):
        """Test getting a non-existent package."""
        fake_id = uuid.uuid4()
        response = await client.get(f"/api/v1/packages/{fake_id}")
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_get_package_with_versions(
        self, client, sample_package_with_versions
    ):
        """Test getting a package includes its versions."""
        package, versions = sample_package_with_versions
        response = await client.get(f"/api/v1/packages/{package.id}")
        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "requests"
        assert len(data.get("versions", [])) >= 1

    @pytest.mark.asyncio
    async def test_get_package_invalid_id(self, client):
        """Test getting a package with an invalid UUID."""
        response = await client.get("/api/v1/packages/not-a-uuid")
        assert response.status_code == 422


class TestPackageVersions:
    """Tests for GET /api/v1/packages/{package_id}/versions"""

    @pytest.mark.asyncio
    async def test_get_versions(self, client, sample_package_with_versions):
        """Test getting versions for a package."""
        package, versions = sample_package_with_versions
        response = await client.get(f"/api/v1/packages/{package.id}/versions")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 1

    @pytest.mark.asyncio
    async def test_get_versions_not_found(self, client):
        """Test getting versions for non-existent package."""
        fake_id = uuid.uuid4()
        response = await client.get(f"/api/v1/packages/{fake_id}/versions")
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_get_versions_pagination(
        self, client, sample_package_with_versions
    ):
        """Test version listing pagination."""
        package, _ = sample_package_with_versions
        response = await client.get(
            f"/api/v1/packages/{package.id}/versions?page=1&page_size=2"
        )
        assert response.status_code == 200
        data = response.json()
        assert data["page"] == 1
        assert data["page_size"] == 2

    @pytest.mark.asyncio
    async def test_suggest_packages(self, client, sample_package):
        """Test autocomplete suggestions return DB packages and popular recommendations."""
        response = await client.get("/api/v1/packages/suggest?q=fas&ecosystem=pypi")
        assert response.status_code == 200
        data = response.json()
        assert data["query"] == "fas"
        assert any(s["name"] == "fastapi" and s["in_graph"] is True for s in data["suggestions"])

        popular_resp = await client.get("/api/v1/packages/suggest?q=jin&ecosystem=pypi")
        assert popular_resp.status_code == 200
        assert any(s["name"] == "jinja2" for s in popular_resp.json()["suggestions"])
