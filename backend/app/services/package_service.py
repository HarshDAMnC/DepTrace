"""Business-logic service for package queries and operations."""

from __future__ import annotations

import logging
import math
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.ingestion.pypi_client import PyPIClient
from app.redis.client import cache_manager
from app.repositories.package_repository import PackageRepository
from app.schemas.package import (
    PackageDetailResponse,
    PackageListResponse,
    PackageResponse,
    PackageSuggestion,
    PackageSuggestResponse,
    PackageVersionResponse,
)

logger = logging.getLogger(__name__)

POPULAR_PACKAGES: dict[str, list[tuple[str, str]]] = {
    "pypi": [
        ("urllib3", "HTTP library with thread-safe connection pooling"),
        ("requests", "Python HTTP for Humans"),
        ("fastapi", "Modern, high-performance web framework"),
        ("starlette", "Lightweight ASGI framework"),
        ("pydantic", "Data validation using Python type hints"),
        ("django", "High-level Python web framework"),
        ("flask", "Lightweight WSGI web application framework"),
        ("jinja2", "Fast, expressive templating engine"),
        ("cryptography", "Cryptographic recipes and primitives"),
        ("pyjwt", "JSON Web Token implementation in Python"),
        ("pyyaml", "YAML parser and emitter for Python"),
        ("pillow", "Python Imaging Library (Fork)"),
        ("numpy", "Fundamental package for array computing"),
        ("pandas", "Data analysis and manipulation library"),
        ("sqlalchemy", "Python SQL toolkit and ORM"),
        ("httpx", "Next-generation HTTP client for Python"),
        ("aiohttp", "Async HTTP client/server for asyncio"),
        ("werkzeug", "Comprehensive WSGI web application library"),
        ("certifi", "Mozilla's curated collection of Root Certificates"),
        ("setuptools", "Easily download, build, install, upgrade Python packages"),
        ("uvicorn", "Lightning-fast ASGI server implementation"),
        ("celery", "Distributed task queue"),
        ("redis", "Python client for Redis key-value store"),
        ("boto3", "AWS SDK for Python"),
        ("cryptography", "Cryptographic recipes and primitives"),
        ("tornado", "Python web framework and async networking library"),
        ("anyio", "High level compatibility layer for async event loops"),
        ("idna", "Internationalized Domain Names in Applications"),
    ],
    "npm": [
        ("lodash", "Modular utility library for JavaScript"),
        ("express", "Fast, unopinionated, minimalist web framework"),
        ("axios", "Promise-based HTTP client for browser and node.js"),
        ("jsonwebtoken", "JSON Web Token implementation for Node.js"),
        ("minimist", "Parse argument options"),
        ("react", "JavaScript library for building user interfaces"),
        ("next", "The React Framework"),
        ("typescript", "Language for application scale JavaScript"),
        ("webpack", "Module bundler for modern JavaScript applications"),
        ("semver", "The semantic version parser used by npm"),
    ],
}


class PackageService:
    """Business logic for package operations."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.package_repo = PackageRepository(db)

    async def search_packages(
        self,
        query: str = "",
        ecosystem: str | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> PackageListResponse:
        """Search packages with pagination."""
        offset = (page - 1) * page_size
        packages, total = await self.package_repo.search(
            query=query, ecosystem=ecosystem, offset=offset, limit=page_size
        )

        return PackageListResponse(
            items=[PackageResponse.model_validate(pkg) for pkg in packages],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=math.ceil(total / page_size) if total > 0 else 0,
        )

    async def get_package(self, package_id: UUID) -> PackageDetailResponse | None:
        """Get package with versions."""
        package = await self.package_repo.get_by_id(package_id)
        if not package:
            return None
        return PackageDetailResponse.model_validate(package)

    async def get_package_versions(
        self, package_id: UUID, page: int = 1, page_size: int = 50
    ) -> dict | None:
        """Get paginated versions for a package."""
        # First check package exists
        package = await self.package_repo.get_by_id(package_id)
        if not package:
            return None

        offset = (page - 1) * page_size
        versions, total = await self.package_repo.get_versions(
            package_id=package_id, offset=offset, limit=page_size
        )

        return {
            "items": [PackageVersionResponse.model_validate(v) for v in versions],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": math.ceil(total / page_size) if total > 0 else 0,
        }

    async def suggest_packages(
        self,
        query: str = "",
        ecosystem: str = "pypi",
        limit: int = 12,
    ) -> PackageSuggestResponse:
        """Return ranked package suggestions from the local graph + curated registry catalog."""
        clean_q = query.strip().lower()
        eco = ecosystem.lower()
        cache_key = f"suggest:{eco}:{clean_q}:{limit}"
        cached = await cache_manager.get(cache_key)
        if cached is not None:
            return PackageSuggestResponse.model_validate(cached)

        db_packages, _ = await self.package_repo.search(
            query=clean_q, ecosystem=eco, offset=0, limit=50
        )

        suggestions_map: dict[str, PackageSuggestion] = {}
        for pkg in db_packages:
            key = pkg.name.lower()
            suggestions_map[key] = PackageSuggestion(
                name=pkg.name,
                ecosystem=pkg.ecosystem,
                latest_version=pkg.latest_version,
                in_graph=True,
                package_id=str(pkg.id),
                description=pkg.description,
            )

        for pop_name, pop_desc in POPULAR_PACKAGES.get(eco, []):
            if clean_q and clean_q not in pop_name.lower():
                continue
            if pop_name.lower() not in suggestions_map:
                suggestions_map[pop_name.lower()] = PackageSuggestion(
                    name=pop_name,
                    ecosystem=eco,
                    latest_version=None,
                    in_graph=False,
                    package_id=None,
                    description=pop_desc,
                )

        def _rank(item: PackageSuggestion) -> tuple[int, int, str]:
            starts = 0 if (clean_q and item.name.lower().startswith(clean_q)) else 1
            in_db = 0 if item.in_graph else 1
            return (starts, in_db, item.name.lower())

        ranked = sorted(suggestions_map.values(), key=_rank)[:limit]

        # If exact query looks like a PyPI package not yet in suggestions, probe PyPI metadata lightly
        if clean_q and len(clean_q) >= 2 and eco == "pypi" and not any(
            s.name.lower() == clean_q for s in ranked
        ):
            settings = get_settings()
            client = PyPIClient(base_url=settings.PYPI_BASE_URL, timeout=4)
            try:
                info = await client.fetch_package_metadata(clean_q, max_retries=1)
                ranked.insert(
                    0,
                    PackageSuggestion(
                        name=info.name,
                        ecosystem="pypi",
                        latest_version=info.latest_version,
                        in_graph=False,
                        package_id=None,
                        description=info.summary,
                    ),
                )
                ranked = ranked[:limit]
            except Exception:
                pass
            finally:
                await client.close()

        response = PackageSuggestResponse(
            query=query,
            ecosystem=eco,
            suggestions=ranked,
        )
        await cache_manager.set(cache_key, response.model_dump(), ttl_seconds=300)
        return response

    async def get_package_version_suggestions(
        self, package_name: str, ecosystem: str = "pypi", limit: int = 25
    ) -> list[str]:
        """Return recent/known versions for a package (from local DB or PyPI)."""
        clean_name = package_name.strip().lower()
        eco = ecosystem.lower()
        cache_key = f"pkg_versions:{eco}:{clean_name}:{limit}"
        cached = await cache_manager.get(cache_key)
        if cached is not None:
            return cached

        versions_list: list[str] = []
        existing = await self.package_repo.get_by_name_and_ecosystem(clean_name, eco)
        if existing:
            db_vers, _ = await self.package_repo.get_versions(existing.id, offset=0, limit=limit)
            versions_list = [v.version for v in db_vers]

        if not versions_list and eco == "pypi":
            settings = get_settings()
            client = PyPIClient(base_url=settings.PYPI_BASE_URL, timeout=5)
            try:
                info = await client.fetch_package_metadata(clean_name, max_retries=1)
                versions_list = list(reversed(list(info.versions.keys())))[:limit]
            except Exception:
                versions_list = []
            finally:
                await client.close()

        await cache_manager.set(cache_key, versions_list, ttl_seconds=600)
        return versions_list
