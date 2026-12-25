"""Version-aware client for Google OSV (Open Source Vulnerabilities) API."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core.config import get_settings
from app.parsers.version_resolver import compare_versions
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
    affected_ranges: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class OSVQueryResult:
    """Distinguishes verified clean results from OSV API outages."""

    package_name: str
    ecosystem: str
    version: str | None
    vulnerabilities: list[VulnerabilityRecord]
    scan_complete: bool = True
    error: str | None = None


def is_version_in_affected_ranges(
    version: str | None,
    affected_versions: list[str],
    affected_ranges: list[dict[str, Any]],
    ecosystem: str = "pypi",
) -> bool:
    """Verify whether `version` falls within an advisory's affected versions or ranges.

    If no version is provided, returns True (unversioned package-level match).
    If neither `affected_versions` nor `affected_ranges` exist in the advisory,
    conservatively returns True.
    """
    if not version:
        return True

    eco = "npm" if ecosystem.lower() == "npm" else "pypi"
    if affected_versions:
        for av in affected_versions:
            if compare_versions(version, av, ecosystem=eco) == 0:
                return True

    if affected_ranges:
        for r in affected_ranges:
            events = r.get("events", [])
            introduced: str | None = None
            fixed: str | None = None
            last_affected: str | None = None
            for ev in events:
                if "introduced" in ev:
                    introduced = str(ev["introduced"])
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
                if "last_affected" in ev:
                    last_affected = str(ev["last_affected"])

            # Check interval [introduced, fixed) or [introduced, last_affected]
            if introduced and introduced != "0":
                if compare_versions(version, introduced, ecosystem=eco) < 0:
                    continue
            if fixed:
                if compare_versions(version, fixed, ecosystem=eco) >= 0:
                    continue
            if last_affected:
                if compare_versions(version, last_affected, ecosystem=eco) > 0:
                    continue
            if introduced is not None or fixed is not None or last_affected is not None:
                return True
        return False

    return not affected_versions


def is_version_safe_for_advisories(
    candidate_version: str,
    advisories: list[VulnerabilityRecord | dict[str, Any]],
    ecosystem: str = "pypi",
) -> bool:
    """Return True only if `candidate_version` is outside every advisory's affected range."""
    for adv in advisories:
        aff_vers = adv.affected_versions if isinstance(adv, VulnerabilityRecord) else (adv.get("affected_versions") or [])
        aff_ranges = adv.affected_ranges if isinstance(adv, VulnerabilityRecord) else (adv.get("affected_ranges") or [])
        if is_version_in_affected_ranges(candidate_version, aff_vers, aff_ranges, ecosystem=ecosystem):
            return False
    return True


class OSVClient:
    """Asynchronous client for querying version-aware advisories from OSV.dev."""

    def __init__(self, base_url: str | None = None, timeout: float = 10.0) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.OSV_BASE_URL).rstrip("/")
        self.timeout = timeout

    def _normalize_severity(self, vuln_data: dict[str, Any]) -> tuple[str, float | None]:
        database_specific = vuln_data.get("database_specific", {})
        severity_label = database_specific.get("severity")
        if severity_label and isinstance(severity_label, str):
            label = severity_label.upper()
            if label in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                score = 9.5 if label == "CRITICAL" else (8.0 if label == "HIGH" else (5.5 if label == "MEDIUM" else 3.0))
                return label, score

        for s in vuln_data.get("severity", []):
            score_str = s.get("score")
            if score_str and isinstance(score_str, str) and score_str.startswith("CVSS:"):
                return "HIGH", 7.5

        return "MEDIUM", 5.0

    def _parse_vuln(
        self, item: dict[str, Any], package_name: str, ecosystem: str
    ) -> VulnerabilityRecord:
        vuln_id = item.get("id", "UNKNOWN")
        summary = item.get("summary") or (item.get("details", "")[:200])
        details = item.get("details", "")
        severity, score = self._normalize_severity(item)

        affected_versions: list[str] = []
        fixed_versions: list[str] = []
        affected_ranges: list[dict[str, Any]] = []

        for aff in item.get("affected", []):
            aff_pkg = (aff.get("package") or {}).get("name", "")
            if aff_pkg and aff_pkg.lower().replace("_", "-") != package_name.lower().replace("_", "-"):
                continue
            for v in aff.get("versions", []):
                affected_versions.append(str(v))
            for r in aff.get("ranges", []):
                affected_ranges.append(r)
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
            affected_versions=list(dict.fromkeys(affected_versions))[:50],
            fixed_versions=list(dict.fromkeys(fixed_versions))[:15],
            references=refs[:5],
            affected_ranges=affected_ranges,
        )

    async def query_package_detailed(
        self,
        package_name: str,
        ecosystem: str = "PyPI",
        version: str | None = None,
    ) -> OSVQueryResult:
        """Query OSV for a package and optional exact version, preserving scan completeness."""
        eco_api = "npm" if ecosystem.lower() == "npm" else "PyPI"
        cache_key = f"osv:v2:{eco_api.lower()}:{package_name.lower()}:{version or 'all'}"
        cached = await cache_manager.get(cache_key)
        if cached is not None:
            records = [VulnerabilityRecord(**v) for v in cached]
            return OSVQueryResult(
                package_name=package_name,
                ecosystem=eco_api,
                version=version,
                vulnerabilities=records,
                scan_complete=True,
            )

        payload: dict[str, Any] = {
            "package": {"name": package_name, "ecosystem": eco_api}
        }
        if version:
            payload["version"] = version

        results: list[VulnerabilityRecord] = []
        url = f"{self.base_url}/query"

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, json=payload)
                if resp.status_code != 200:
                    return OSVQueryResult(
                        package_name=package_name,
                        ecosystem=eco_api,
                        version=version,
                        vulnerabilities=[],
                        scan_complete=False,
                        error=f"OSV returned HTTP {resp.status_code}",
                    )
                data = resp.json()
                for v in data.get("vulns", []):
                    parsed = self._parse_vuln(v, package_name, eco_api)
                    if version is None or is_version_in_affected_ranges(
                        version, parsed.affected_versions, parsed.affected_ranges, eco_api
                    ):
                        results.append(parsed)
        except Exception as exc:
            logger.warning("Failed to query OSV for %s: %s", package_name, exc)
            # IMPORTANT: Never cache failed OSV calls as zero vulnerabilities!
            return OSVQueryResult(
                package_name=package_name,
                ecosystem=eco_api,
                version=version,
                vulnerabilities=[],
                scan_complete=False,
                error=str(exc),
            )

        dict_records = [r.__dict__ for r in results]
        await cache_manager.set(cache_key, dict_records, ttl_seconds=3600)
        return OSVQueryResult(
            package_name=package_name,
            ecosystem=eco_api,
            version=version,
            vulnerabilities=results,
            scan_complete=True,
        )

    async def get_vulnerabilities_for_package(
        self,
        package_name: str,
        ecosystem: str = "PyPI",
        version: str | None = None,
    ) -> list[VulnerabilityRecord]:
        """Backward-compatible wrapper returning matched advisories."""
        res = await self.query_package_detailed(package_name, ecosystem=ecosystem, version=version)
        return res.vulnerabilities

    async def query_batch_detailed(
        self,
        packages: list[tuple[str, str | None]],
        ecosystem: str = "PyPI",
    ) -> dict[str, OSVQueryResult]:
        """Concurrent version-aware OSV batch query preserving per-package scan coverage."""
        eco_name = "npm" if ecosystem.lower() == "npm" else "PyPI"
        results: dict[str, OSVQueryResult] = {}
        sem = asyncio.Semaphore(5)

        async def _fetch(pkg_name: str, ver: str | None) -> None:
            async with sem:
                res = await self.query_package_detailed(pkg_name, eco_name, ver)
                results[f"{pkg_name.lower()}@{ver or ''}"] = res
                results[pkg_name.lower()] = res

        await asyncio.gather(*[_fetch(n, v) for n, v in packages], return_exceptions=False)
        return results

    async def query_batch(
        self,
        packages: list[tuple[str, str | None]],
        ecosystem: str = "PyPI",
    ) -> dict[str, list[VulnerabilityRecord]]:
        """Backward-compatible batch query returning advisory lists."""
        detailed = await self.query_batch_detailed(packages, ecosystem=ecosystem)
        return {
            name.lower(): detailed[name.lower()].vulnerabilities
            for name, _ in packages
            if name.lower() in detailed
        }
