"""Vulnerability query and scanning API endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.dependencies import require_permission
from app.db.models.user import User
from app.integrations.osv_client import OSVClient
from app.schemas.vulnerability import PackageScanRequest, PackageScanResponse, VulnerabilityOut

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get(
    "/package/{package_name}",
    response_model=PackageScanResponse,
    summary="Query known vulnerabilities for package and optional exact version",
)
async def get_package_vulnerabilities(
    package_name: str,
    ecosystem: str = Query(default="PyPI", description="Package ecosystem: PyPI or npm"),
    version: str | None = Query(default=None, description="Optional specific version string"),
) -> PackageScanResponse:
    """Query Google OSV for security advisories affecting a package version."""
    client = OSVClient()
    res = await client.query_package_detailed(package_name, ecosystem, version)
    if not res.scan_complete:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"OSV vulnerability service unavailable: {res.error or 'query failed'}",
        )
    vulns = res.vulnerabilities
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
    summary="Scan specific package and version for vulnerabilities",
)
async def scan_package(
    payload: PackageScanRequest,
    _analyst: User = Depends(require_permission("vulnerability:scan")),
) -> PackageScanResponse:
    """Scan a package and version against the OSV database (requires `vulnerability:scan`)."""
    client = OSVClient()
    res = await client.query_package_detailed(
        payload.package_name, payload.ecosystem, payload.version
    )
    if not res.scan_complete:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"OSV vulnerability service unavailable: {res.error or 'query failed'}",
        )
    vulns = res.vulnerabilities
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
