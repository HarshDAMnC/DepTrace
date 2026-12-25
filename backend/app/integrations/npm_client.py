"""Async client for fetching package metadata from the npm registry."""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from app.redis.client import cache_manager

logger = logging.getLogger(__name__)


@dataclass
class NpmPackageInfo:
    name: str
    summary: str | None
    homepage_url: str | None
    repository_url: str | None
    latest_version: str | None
    versions: dict[str, dict]  # version -> {dependencies: dict[str, str]}


class NpmClientError(Exception):
    pass


class NpmPackageNotFoundError(NpmClientError):
    pass


class NpmClient:
    """Async HTTP client for npm registry metadata with Redis caching."""

    def __init__(self, base_url: str = "https://registry.npmjs.org", timeout: float = 12.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    async def fetch_package_metadata(self, package_name: str) -> NpmPackageInfo:
        clean = package_name.strip().lower()
        cache_key = f"registry:npm:{clean}"
        cached = await cache_manager.get(cache_key)
        if cached is not None:
            return NpmPackageInfo(**cached)

        url = f"{self.base_url}/{clean}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                resp = await client.get(url, headers={"Accept": "application/json"})
            if resp.status_code == 404:
                raise NpmPackageNotFoundError(f"Package '{package_name}' not found on npm")
            if resp.status_code != 200:
                raise NpmClientError(f"npm registry returned HTTP {resp.status_code}")
            data = resp.json()
        except NpmClientError:
            raise
        except Exception as exc:
            raise NpmClientError(f"Network error fetching npm package '{package_name}': {exc}") from exc

        dist_tags = data.get("dist-tags") or {}
        latest = dist_tags.get("latest")
        raw_versions = data.get("versions") or {}
        versions: dict[str, dict] = {}
        # Keep up to 30 recent versions + latest to avoid huge payloads
        ver_keys = list(raw_versions.keys())[-30:]
        if latest and latest in raw_versions and latest not in ver_keys:
            ver_keys.append(latest)

        for v in ver_keys:
            vdata = raw_versions.get(v) or {}
            versions[v] = {
                "dependencies": vdata.get("dependencies") or {},
                "devDependencies": vdata.get("devDependencies") or {},
            }

        repo_obj = data.get("repository")
        repo_url = repo_obj.get("url") if isinstance(repo_obj, dict) else (repo_obj if isinstance(repo_obj, str) else None)
        info = NpmPackageInfo(
            name=data.get("name", clean),
            summary=data.get("description"),
            homepage_url=data.get("homepage"),
            repository_url=repo_url,
            latest_version=latest,
            versions=versions,
        )
        await cache_manager.set(cache_key, info.__dict__, ttl_seconds=600)
        return info
