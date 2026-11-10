"""Async client for fetching package metadata from the PyPI JSON API."""

from __future__ import annotations

import asyncio
import logging
import random
import re
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ParsedRequirement:
    """A parsed package requirement."""
    package_name: str
    version_constraint: str | None = None
    is_optional: bool = False
    extra: str | None = None


def parse_pep508_requirement(req_str: str) -> ParsedRequirement | None:
    """Parse a PEP 508 requirement specification.

    Examples:
        - "starlette >=0.37.2,<1.0.0"
        - "uvicorn[standard]>=0.12.0; extra == 'all'"
        - "pydantic!=1.8,>=1.7.4"
    """
    if not req_str or not req_str.strip():
        return None

    req_str = req_str.strip()

    # Split environment markers if present (after ';')
    marker = None
    if ";" in req_str:
        req_str, marker_part = req_str.split(";", 1)
        req_str = req_str.strip()
        marker = marker_part.strip()

    is_optional = False
    extra = None
    if marker:
        if "extra ==" in marker or "extra==" in marker:
            is_optional = True
            extra_match = re.search(r'extra\s*==\s*[\'"]([^\'"]+)[\'"]', marker)
            if extra_match:
                extra = extra_match.group(1)

    # Match package name (including optional [extras]) and version constraints
    match = re.match(r"^([a-zA-Z0-9_\-\.]+)(?:\[[^\]]*\])?(?:\s*(.*))?$", req_str)
    if not match:
        return None

    raw_name, constraints = match.groups()
    clean_name = raw_name.lower().replace("_", "-")
    clean_constraints = constraints.strip() if constraints else None
    if clean_constraints == "":
        clean_constraints = None

    return ParsedRequirement(
        package_name=clean_name,
        version_constraint=clean_constraints,
        is_optional=is_optional,
        extra=extra,
    )


@dataclass
class PyPIPackageInfo:
    """Parsed PyPI package metadata."""

    name: str
    summary: str | None
    description: str | None
    homepage_url: str | None
    repository_url: str | None
    latest_version: str | None
    versions: dict[str, dict]  # version -> {release_date, requires_dist, parsed_dependencies, metadata}


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class PyPIClientError(Exception):
    """Base error for PyPI client."""
    pass


class PackageNotFoundError(PyPIClientError):
    """Package not found on PyPI."""
    pass


class RateLimitError(PyPIClientError):
    """Rate limited by PyPI."""

    def __init__(self, retry_after: int = 60):
        self.retry_after = retry_after
        super().__init__(f"Rate limited. Retry after {retry_after}s")


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class PyPIClient:
    """Async HTTP client for the PyPI JSON API with retry and rate-limit handling."""

    def __init__(
        self,
        base_url: str = "https://pypi.org/pypi",
        timeout: int = 30,
        max_concurrency: int = 5,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout),
                headers={
                    "Accept": "application/json",
                    "User-Agent": "DepTrace/1.0",
                },
                follow_redirects=True,
            )
        return self._client

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def fetch_package_metadata(
        self, package_name: str, max_retries: int = 3
    ) -> PyPIPackageInfo:
        """Fetch package metadata from PyPI with retry logic."""
        url = f"{self.base_url}/{package_name}/json"
        last_error: PyPIClientError | None = None

        for attempt in range(max_retries):
            try:
                async with self._semaphore:
                    client = await self._get_client()
                    response = await client.get(url)

                if response.status_code == 200:
                    return self._parse_response(response.json())
                elif response.status_code == 404:
                    raise PackageNotFoundError(
                        f"Package '{package_name}' not found on PyPI"
                    )
                elif response.status_code == 429:
                    retry_after = int(response.headers.get("Retry-After", "60"))
                    if attempt < max_retries - 1:
                        wait = min(retry_after, 120)
                        logger.warning(
                            "Rate limited by PyPI. Waiting %ds (attempt %d/%d)",
                            wait,
                            attempt + 1,
                            max_retries,
                        )
                        await asyncio.sleep(wait)
                        continue
                    raise RateLimitError(retry_after)
                else:
                    last_error = PyPIClientError(
                        f"PyPI returned status {response.status_code} for '{package_name}'"
                    )

            except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as e:
                last_error = PyPIClientError(
                    f"Network error fetching '{package_name}': {e!s}"
                )
                logger.warning(
                    "Network error (attempt %d/%d): %s", attempt + 1, max_retries, e
                )

            if attempt < max_retries - 1:
                # Exponential back-off with jitter
                base_delay = 2 ** attempt
                jitter = random.uniform(0, base_delay * 0.5)
                wait_time = base_delay + jitter
                logger.info(
                    "Retrying in %.1fs (attempt %d/%d)",
                    wait_time,
                    attempt + 1,
                    max_retries,
                )
                await asyncio.sleep(wait_time)

        raise last_error or PyPIClientError(
            f"Failed to fetch '{package_name}' after {max_retries} attempts"
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_response(self, data: dict) -> PyPIPackageInfo:
        """Parse a PyPI JSON API response into structured data."""
        info = data.get("info", {})
        releases = data.get("releases", {})

        # Extract repository URL from project_urls
        project_urls: dict = info.get("project_urls") or {}
        repository_url = (
            project_urls.get("Repository")
            or project_urls.get("Source")
            or project_urls.get("Source Code")
            or project_urls.get("GitHub")
            or project_urls.get("Code")
        )

        homepage_url = (
            info.get("home_page")
            or project_urls.get("Homepage")
            or project_urls.get("Home")
        )

        # Parse versions with release dates and metadata
        versions: dict[str, dict] = {}
        for version_str, release_files in releases.items():
            if not release_files:
                versions[version_str] = {
                    "release_date": None,
                    "requires_dist": None,
                    "metadata": {},
                }
                continue

            first_file = release_files[0] if release_files else {}
            upload_time = first_file.get("upload_time_iso_8601") or first_file.get(
                "upload_time"
            )

            requires_dist = first_file.get("requires_dist") or info.get(
                "requires_dist"
            )

            parsed_deps = []
            if requires_dist and isinstance(requires_dist, list):
                for req in requires_dist:
                    parsed = parse_pep508_requirement(req)
                    if parsed:
                        parsed_deps.append(parsed)

            versions[version_str] = {
                "release_date": upload_time,
                "requires_dist": requires_dist,
                "parsed_dependencies": parsed_deps,
                "metadata": {
                    "python_requires": first_file.get("requires_python")
                    or info.get("requires_python"),
                    "size": first_file.get("size"),
                    "packagetype": first_file.get("packagetype"),
                },
            }

        return PyPIPackageInfo(
            name=info.get("name", ""),
            summary=info.get("summary"),
            description=info.get("description"),
            homepage_url=homepage_url,
            repository_url=repository_url,
            latest_version=info.get("version"),
            versions=versions,
        )
