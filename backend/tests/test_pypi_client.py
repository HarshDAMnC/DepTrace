"""Tests for PyPI client."""

import pytest
import pytest_asyncio
import httpx

from app.ingestion.pypi_client import (
    PyPIClient,
    PyPIPackageInfo,
    PackageNotFoundError,
    PyPIClientError,
    RateLimitError,
)
from tests.conftest import MOCK_PYPI_RESPONSE, MOCK_PYPI_RESPONSE_MINIMAL


class TestPyPIClient:
    """Tests for the PyPIClient class."""

    @pytest_asyncio.fixture
    async def pypi_client(self):
        client = PyPIClient(
            base_url="https://pypi.org/pypi", timeout=10, max_concurrency=5
        )
        yield client
        await client.close()

    @pytest.mark.asyncio
    async def test_parse_response_full(self, pypi_client):
        """Test parsing a full PyPI response."""
        result = pypi_client._parse_response(MOCK_PYPI_RESPONSE)

        assert isinstance(result, PyPIPackageInfo)
        assert result.name == "flask"
        assert (
            result.summary
            == "A simple framework for building complex web applications."
        )
        assert result.latest_version == "3.1.0"
        assert result.repository_url == "https://github.com/pallets/flask"
        assert result.homepage_url == "https://flask.palletsprojects.com"
        assert "3.0.0" in result.versions
        assert "3.1.0" in result.versions

    @pytest.mark.asyncio
    async def test_parse_response_minimal(self, pypi_client):
        """Test parsing a minimal PyPI response."""
        result = pypi_client._parse_response(MOCK_PYPI_RESPONSE_MINIMAL)

        assert result.name == "tiny-package"
        assert result.summary is None
        assert result.homepage_url is None
        assert result.repository_url is None
        assert "0.1.0" in result.versions

    @pytest.mark.asyncio
    async def test_fetch_success(self, pypi_client, monkeypatch):
        """Test successful package fetch with mocked HTTP."""
        mock_response = httpx.Response(200, json=MOCK_PYPI_RESPONSE)

        mock_http_client = httpx.AsyncClient()

        async def mock_get(url, **kwargs):
            return mock_response

        monkeypatch.setattr(mock_http_client, "get", mock_get)
        pypi_client._client = mock_http_client

        result = await pypi_client.fetch_package_metadata("flask")
        assert result.name == "flask"
        assert result.latest_version == "3.1.0"

    @pytest.mark.asyncio
    async def test_fetch_not_found(self, pypi_client, monkeypatch):
        """Test 404 response raises PackageNotFoundError."""
        mock_response = httpx.Response(404)

        mock_http_client = httpx.AsyncClient()

        async def mock_get(url, **kwargs):
            return mock_response

        monkeypatch.setattr(mock_http_client, "get", mock_get)
        pypi_client._client = mock_http_client

        with pytest.raises(PackageNotFoundError):
            await pypi_client.fetch_package_metadata("nonexistent-package-xyz")

    @pytest.mark.asyncio
    async def test_fetch_server_error_retries(self, pypi_client, monkeypatch):
        """Test that server errors trigger retries."""
        call_count = 0

        async def mock_get(url, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                return httpx.Response(500)
            return httpx.Response(200, json=MOCK_PYPI_RESPONSE)

        mock_http_client = httpx.AsyncClient()
        monkeypatch.setattr(mock_http_client, "get", mock_get)
        pypi_client._client = mock_http_client

        result = await pypi_client.fetch_package_metadata("flask", max_retries=3)
        assert result.name == "flask"
        assert call_count == 3

    @pytest.mark.asyncio
    async def test_fetch_timeout(self, pypi_client, monkeypatch):
        """Test timeout handling with retries."""

        async def mock_get(url, **kwargs):
            raise httpx.TimeoutException("Connection timed out")

        mock_http_client = httpx.AsyncClient()
        monkeypatch.setattr(mock_http_client, "get", mock_get)
        pypi_client._client = mock_http_client

        with pytest.raises(PyPIClientError, match="Network error"):
            await pypi_client.fetch_package_metadata("flask", max_retries=2)

    @pytest.mark.asyncio
    async def test_version_parsing(self, pypi_client):
        """Test that version release dates are parsed correctly."""
        result = pypi_client._parse_response(MOCK_PYPI_RESPONSE)

        version_3_1 = result.versions["3.1.0"]
        assert version_3_1["release_date"] == "2025-02-14T10:00:00Z"
        assert version_3_1["metadata"]["python_requires"] == ">=3.9"

    @pytest.mark.asyncio
    async def test_parse_empty_releases(self, pypi_client):
        """Test handling of empty release files."""
        result = pypi_client._parse_response(MOCK_PYPI_RESPONSE_MINIMAL)

        version = result.versions["0.1.0"]
        assert version["release_date"] is None
