"""Client for Google OSV (Open Source Vulnerabilities) API."""

import asyncio
import logging
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.config import get_settings
from app.redis.client import cache_manager

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityRecord:
    vuln_id: str
    package_name: str
    ecosystem: str
    summary: str
    details: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    cvss_score: float | None
    affected_versions: list[str]
    fixed_versions: list[str]
    references: list[str]


class OSVClient:
    """Asynchronous client for querying vulnerability data from OSV.dev."""

    def __init__(self, base_url: str | None = None, timeout: float = 10.0) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.OSV_BASE_URL).rstrip("/")
        self.timeout = timeout

    def _normalize_severity(self, vuln_data: dict[str, Any]) -> tuple[str, float | None]:
        """Extract or calculate normalized severity and CVSS score."""
        database_specific = vuln_data.get("database_specific", {})
        severity_label = database_specific.get("severity")
        if severity_label and isinstance(severity_label, str):
            label = severity_label.upper()
            if label in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                return label, 9.5 if label == "CRITICAL" else (8.0 if label == "HIGH" else 5.5)

        # Check severity list
        severities = vuln_data.get("severity", [])
        for s in severities:
            score_str = s.get("score")
            if score_str and isinstance(score_str, str) and score_str.startswith("CVSS:"):
                # Rough estimate from CVSS vector or default to HIGH
                return "HIGH", 7.5

        return "MEDIUM", 5.0

    def _parse_vuln(self, item: dict[str, Any], package_name: str, ecosystem: str) -> VulnerabilityRecord:
        """Parse raw OSV JSON item into a normalized record."""
        vuln_id = item.get("id", "UNKNOWN")
        summary = item.get("summary") or item.get("details", "")[:200]
        details = item.get("details", "")
        severity, score = self._normalize_severity(item)

        affected_versions: list[str] = []
        fixed_versions: list[str] = []
        for aff in item.get("affected", []):
            for v in aff.get("versions", []):
                affected_versions.append(str(v))
            for r in aff.get("ranges", []):
                for event in r.get("events", []):
                    if "fixed" in event:
                        fixed_versions.append(str(event["fixed"]))

        refs = [r.get("url", "") for r in item.get("references", []) if "url" in r]

        return VulnerabilityRecord(
            vuln_id=vuln_id,
            package_name=package_name.lower(),
            ecosystem=ecosystem,
            summary=summary,
            details=details,
            severity=severity,
            cvss_score=score,
            affected_versions=affected_versions[:20],
            fixed_versions=fixed_versions[:10],
            references=refs[:5],
        )

    async def get_vulnerabilities_for_package(
        self,
        package_name: str,
        ecosystem: str = "PyPI",
        version: str | None = None,
    ) -> list[VulnerabilityRecord]:
        """Query OSV for vulnerabilities affecting a specific package and optional version."""
        cache_key = f"osv:{ecosystem.lower()}:{package_name.lower()}:{version or 'all'}"
        cached = await cache_manager.get(cache_key)
        if cached is not None:
            return [VulnerabilityRecord(**v) for v in cached]

        payload: dict[str, Any] = {
            "package": {
                "name": package_name,
                "ecosystem": "npm" if ecosystem.lower() == "npm" else "PyPI",
            }
        }
        if version:
            payload["version"] = version

        results: list[VulnerabilityRecord] = []
        url = f"{self.base_url}/query"

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    vulns = data.get("vulns", [])
                    for v in vulns:
                        results.append(self._parse_vuln(v, package_name, ecosystem))
        except Exception as exc:
            logger.warning("Failed to query OSV for %s: %s", package_name, exc)

        # Cache results for 1 hour
        dict_records = [r.__dict__ for r in results]
        await cache_manager.set(cache_key, dict_records, ttl_seconds=3600)
        return results

    async def query_batch(
        self,
        packages: list[tuple[str, str | None]],  # (name, version)
        ecosystem: str = "PyPI",
    ) -> dict[str, list[VulnerabilityRecord]]:
        """Batch query OSV for multiple packages concurrently."""
        eco_name = "npm" if ecosystem.lower() == "npm" else "PyPI"
        results: dict[str, list[VulnerabilityRecord]] = {}

        # Run concurrent single queries with semaphore to avoid OSV batch schema issues
        sem = asyncio.Semaphore(5)

        async def _fetch(pkg_name: str, ver: str | None):
            async with sem:
                vulns = await self.get_vulnerabilities_for_package(pkg_name, eco_name, ver)
                results[pkg_name.lower()] = vulns

        tasks = [_fetch(name, ver) for name, ver in packages]
        await asyncio.gather(*tasks, return_exceptions=True)

        return results
