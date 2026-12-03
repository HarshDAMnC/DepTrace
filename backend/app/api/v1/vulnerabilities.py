"""Vulnerability query and scanning API endpoints."""

from fastapi import APIRouter, Depends, Query

from app.core.dependencies import require_role
from app.db.models.user import User
from app.integrations.osv_client import OSVClient
from app.schemas.vulnerability import PackageScanRequest, PackageScanResponse, VulnerabilityOut

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get(
    "/package/{package_name}",
    response_model=PackageScanResponse,
    summary="Query known vulnerabilities for package",
)
async def get_package_vulnerabilities(
    package_name: str,
    ecosystem: str = Query(default="PyPI", description="Package ecosystem: PyPI or npm"),
    version: str | None = Query(default=None, description="Optional specific version string"),
) -> PackageScanResponse:
    """Query Google OSV for security advisories affecting a package."""
    client = OSVClient()
    vulns = await client.get_vulnerabilities_for_package(package_name, ecosystem, version)
    return PackageScanResponse(
        package_name=package_name,
        ecosystem=ecosystem,
        version=version,
        vulnerabilities_count=len(vulns),
        vulnerabilities=[
            VulnerabilityOut(
                vuln_id=v.vuln_id,
                package_name=v.package_name,
                ecosystem=v.ecosystem,
                summary=v.summary,
                details=v.details,
                severity=v.severity,
                cvss_score=v.cvss_score,
                affected_versions=v.affected_versions,
                fixed_versions=v.fixed_versions,
                references_json=v.references,
            )
            for v in vulns
        ],
    )


@router.post(
    "/scan",
    response_model=PackageScanResponse,
    summary="Scan specific package and version for vulnerabilities (analyst+)",
)
async def scan_package(
    payload: PackageScanRequest,
    _analyst: User = Depends(require_role("analyst")),
) -> PackageScanResponse:
    """Scan a package and version against the OSV database (requires `analyst` or `admin`)."""
    client = OSVClient()
    vulns = await client.get_vulnerabilities_for_package(
        payload.package_name, payload.ecosystem, payload.version
    )
    return PackageScanResponse(
        package_name=payload.package_name,
        ecosystem=payload.ecosystem,
        version=payload.version,
        vulnerabilities_count=len(vulns),
        vulnerabilities=[
            VulnerabilityOut(
                vuln_id=v.vuln_id,
                package_name=v.package_name,
                ecosystem=v.ecosystem,
                summary=v.summary,
                details=v.details,
                severity=v.severity,
                cvss_score=v.cvss_score,
                affected_versions=v.affected_versions,
                fixed_versions=v.fixed_versions,
                references_json=v.references,
            )
            for v in vulns
        ],
    )
