"""Project analysis service: version-aware resolution, transitive expansion, OSV matching, and deterministic health scoring."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.dependency import DependencyDeclaration
from app.db.models.package import Package, PackageVersion
from app.db.models.project import Project, ProjectDependency
from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.graph.cycle_detection import detect_cycles
from app.ingestion.pypi_client import PyPIClient
from app.integrations.npm_client import NpmClient
from app.integrations.osv_client import OSVClient
from app.parsers.manifest_parser import parse_manifest
from app.parsers.version_resolver import resolve_dependency_version
from app.redis.client import cache_manager
from app.repositories.graph_repository import GraphRepository
from app.repositories.project_repository import ProjectRepository
from app.schemas.project import (
    ProjectDetailResponse,
    ProjectGraphEdge,
    ProjectGraphNode,
    ProjectGraphResponse,
)
from app.services.health_scoring import compute_project_health

logger = logging.getLogger(__name__)

MAX_TRANSITIVE_DEPTH = 4
MAX_TRANSITIVE_NODES = 80


class ProjectService:
    """Orchestrates version-aware project manifest analysis, OSV checks, and health scoring."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.project_repo = ProjectRepository(db)
        self.graph_repo = GraphRepository(db)
        self.pypi_client = PyPIClient()
        self.npm_client = NpmClient()
        self.osv_client = OSVClient()

    async def _fetch_registry_versions(
        self, package_name: str, ecosystem: str
    ) -> tuple[bool, list[str], dict[str, list[tuple[str, str | None, str]]]]:
        """Fetch available versions and per-version dependencies from PyPI or npm (Redis cached).

        Returns ``(found, versions_list, {version: [(dep_name, constraint, dep_type)]})``.
        """
        eco = ecosystem.lower()
        clean = package_name.strip().lower()
        cache_key = f"registry:meta:v2:{eco}:{clean}"
        cached = await cache_manager.get(cache_key)
        if cached is not None:
            return cached["found"], cached["versions"], cached["deps_by_version"]

        if eco == "pypi":
            try:
                meta = await self.pypi_client.fetch_package_metadata(clean)
                versions = list(meta.versions.keys())
                deps_by_ver: dict[str, list[tuple[str, str | None, str]]] = {}
                for v_str, v_data in meta.versions.items():
                    parsed = v_data.get("parsed_dependencies") or []
                    deps_by_ver[v_str] = [
                        (
                            d.package_name,
                            d.version_constraint,
                            "optional" if getattr(d, "is_optional", False) else "runtime",
                        )
                        for d in parsed
                    ]
                payload = {"found": True, "versions": versions, "deps_by_version": deps_by_ver}
                await cache_manager.set(cache_key, payload, ttl_seconds=600)
                return True, versions, deps_by_ver
            except Exception:
                return False, [], {}
            finally:
                await self.pypi_client.close()

        if eco == "npm":
            try:
                meta = await self.npm_client.fetch_package_metadata(clean)
                versions = list(meta.versions.keys())
                deps_by_ver = {}
                for v_str, v_data in meta.versions.items():
                    edges: list[tuple[str, str | None, str]] = []
                    for dn, dc in (v_data.get("dependencies") or {}).items():
                        edges.append((dn.lower(), str(dc), "runtime"))
                    deps_by_ver[v_str] = edges
                payload = {"found": True, "versions": versions, "deps_by_version": deps_by_ver}
                await cache_manager.set(cache_key, payload, ttl_seconds=600)
                return True, versions, deps_by_ver
            except Exception:
                return False, [], {}

        return False, [], {}

    async def analyze_project(
        self,
        name: str,
        filename: str,
        content: str,
        ecosystem: str = "pypi",
        owner_id: UUID | None = None,
        lockfile_filename: str | None = None,
        lockfile_content: str | None = None,
    ) -> ProjectDetailResponse:
        """Parse manifest (+ optional lockfile), resolve exact/inferred versions,
        expand version-aware transitive dependencies, match OSV advisories by version,
        and compute a deterministic 4-dimension health score.
        """
        parsed = parse_manifest(
            filename,
            content,
            lockfile_filename=lockfile_filename,
            lockfile_content=lockfile_content,
        )
        effective_eco = (parsed.ecosystem or ecosystem).lower()
        lockfile = parsed.lockfile

        # Load local package & version knowledge scoped to ecosystem
        pkg_rows = (
            await self.db.execute(
                select(Package)
                .where(Package.ecosystem == effective_eco)
                .options(selectinload(Package.versions))
            )
        ).scalars().all()
        existing_pkgs: dict[str, Package] = {p.name.lower(): p for p in pkg_rows}

        in_memory_graph = await self.graph_repo.build_in_memory_graph(ecosystem=effective_eco)

        project_id = uuid.uuid4()
        now = datetime.now(timezone.utc)

        # Track resolved dependency entries and edges for project graph
        analyzed_records: list[dict[str, Any]] = []
        proj_edges: list[dict[str, Any]] = []
        root_node_id = f"project:{project_id}"
        visited_dep_keys: set[str] = set()
        expansion_queue: list[tuple[str, str, int, list[str], str]] = []

        # Helper to resolve one package entry
        async def _resolve_entry(
            pkg_name: str,
            specifier: str,
            dep_type: str,
            env_marker: str | None,
            is_direct: bool,
            depth: int,
            parent_key: str | None,
            path: list[str],
        ) -> dict[str, Any]:
            clean_name = pkg_name.strip().lower()
            local_pkg = existing_pkgs.get(clean_name)
            lock_entry = lockfile.packages.get(clean_name) if lockfile else None
            lock_ver = lock_entry.version if lock_entry else None

            local_ver_objs = {pv.version: pv for pv in local_pkg.versions} if local_pkg else {}
            avail_versions = list(local_ver_objs.keys())
            deps_by_ver: dict[str, list[tuple[str, str | None, str]]] = {}
            found_in_registry = bool(local_pkg)

            # Query registry if missing locally or if constraint cannot be checked locally
            if not avail_versions and not lock_ver:
                found_in_registry, reg_vers, deps_by_ver = await self._fetch_registry_versions(
                    clean_name, effective_eco
                )
                avail_versions = reg_vers

            is_broken = False
            broken_reason: str | None = None

            if not found_in_registry and not lock_ver:
                is_broken = True
                broken_reason = f"Package '{clean_name}' not found in local catalog or {effective_eco} registry"
                outcome_ver = None
                res_status = "unresolved"
                res_source = "unavailable"
                latest_stable = local_pkg.latest_version if local_pkg else None
                is_outdated = False
            else:
                outcome = resolve_dependency_version(
                    constraint=specifier or None,
                    available_versions=avail_versions,
                    ecosystem=effective_eco,
                    lockfile_version=lock_ver,
                )
                outcome_ver = outcome.resolved_version
                res_status = outcome.resolution_status
                res_source = outcome.resolution_source
                latest_stable = outcome.latest_stable or (local_pkg.latest_version if local_pkg else None)
                is_outdated = outcome.is_outdated
                if res_status == "incompatible":
                    broken_reason = outcome.reason

            resolved_ver_id: UUID | None = None
            blast_score = 0.0
            impacted_count = 0
            if outcome_ver and outcome_ver in local_ver_objs:
                pv = local_ver_objs[outcome_ver]
                resolved_ver_id = pv.id
                if pv.id in in_memory_graph.nodes:
                    bres = calculate_blast_radius(in_memory_graph, pv.id, max_depth=8)
                    blast_score = bres.blast_radius_score
                    impacted_count = bres.total_affected_packages

            node_key = f"{clean_name}@{outcome_ver}" if outcome_ver else f"{clean_name}@{res_status}"
            rec = {
                "package_name": clean_name,
                "version_specifier": specifier,
                "resolved_version": outcome_ver,
                "resolved_version_id": resolved_ver_id,
                "resolution_status": res_status,
                "resolution_source": res_source,
                "dependency_type": dep_type,
                "environment_marker": env_marker,
                "latest_available_version": latest_stable,
                "is_outdated": is_outdated,
                "parent_package_key": parent_key,
                "dependency_path": path,
                "is_direct": is_direct,
                "is_broken": is_broken,
                "broken_reason": broken_reason,
                "blast_radius_score": round(blast_score, 3),
                "impacted_nodes_count": impacted_count,
                "dependency_depth": depth,
                "node_key": node_key,
                "_deps_by_ver": deps_by_ver,
            }
            return rec

        # 1. Process direct dependencies
        for dep in parsed.dependencies:
            dep_type = "dev" if dep.is_dev else getattr(dep, "dependency_type", "runtime")
            rec = await _resolve_entry(
                pkg_name=dep.name,
                specifier=dep.specifier,
                dep_type=dep_type,
                env_marker=getattr(dep, "environment_marker", None),
                is_direct=True,
                depth=1,
                parent_key=None,
                path=[name, dep.name],
            )
            analyzed_records.append(rec)
            proj_edges.append(
                {
                    "source": root_node_id,
                    "target": f"pkg:{rec['node_key']}",
                    "constraint": dep.specifier or "*",
                    "dependency_type": dep_type,
                    "resolution_status": rec["resolution_status"],
                    "resolution_source": rec["resolution_source"],
                }
            )

            if rec["node_key"] not in visited_dep_keys and rec["resolved_version"]:
                visited_dep_keys.add(rec["node_key"])
                expansion_queue.append(
                    (
                        rec["package_name"],
                        rec["resolved_version"],
                        1,
                        rec["dependency_path"],
                        rec["node_key"],
                    )
                )

        # 2. Expand version-aware transitive dependencies (lockfile, DB declarations, or registry metadata)
        local_pv_edges: dict[UUID, list[tuple[str, str | None, str, str | None]]] = {}
        if existing_pkgs:
            pv_ids = [pv.id for p in existing_pkgs.values() for pv in p.versions]
            if pv_ids:
                decl_rows = (
                    await self.db.execute(
                        select(DependencyDeclaration, Package.name, PackageVersion.version)
                        .join(Package, DependencyDeclaration.target_package_id == Package.id)
                        .outerjoin(
                            PackageVersion,
                            DependencyDeclaration.target_version_id == PackageVersion.id,
                        )
                        .where(DependencyDeclaration.source_version_id.in_(pv_ids))
                    )
                ).all()
                for decl, tgt_name, tgt_ver in decl_rows:
                    local_pv_edges.setdefault(decl.source_version_id, []).append(
                        (
                            tgt_name.lower(),
                            decl.version_constraint,
                            decl.dependency_type,
                            tgt_ver,
                        )
                    )

        while expansion_queue and len(analyzed_records) < MAX_TRANSITIVE_NODES:
            cur_pkg, cur_ver, cur_depth, cur_path, cur_key = expansion_queue.pop(0)
            if cur_depth >= MAX_TRANSITIVE_DEPTH:
                continue

            child_specs: list[tuple[str, str | None, str, str | None]] = []

            # Priority A: Lockfile transitive graph
            if lockfile and cur_pkg in lockfile.packages:
                for child_name, child_c in lockfile.packages[cur_pkg].dependencies:
                    child_specs.append((child_name, child_c, "runtime", None))

            # Priority B: Exact PackageVersion declarations in DB
            if not child_specs and cur_pkg in existing_pkgs:
                for pv in existing_pkgs[cur_pkg].versions:
                    if pv.version == cur_ver and pv.id in local_pv_edges:
                        child_specs = local_pv_edges[pv.id]
                        break

            # Priority C: Registry metadata on exact resolved version
            if not child_specs:
                matching_rec = next((r for r in analyzed_records if r["node_key"] == cur_key), None)
                if matching_rec and cur_ver in matching_rec.get("_deps_by_ver", {}):
                    for cn, cc, ct in matching_rec["_deps_by_ver"][cur_ver]:
                        if ct != "optional":
                            child_specs.append((cn, cc, ct, None))

            for child_name, child_c, child_type, child_locked_ver in child_specs:
                if len(analyzed_records) >= MAX_TRANSITIVE_NODES:
                    break
                if child_name in [p.split("@")[0] for p in cur_path]:
                    # Record edge for cycle visibility without infinite loop
                    proj_edges.append(
                        {
                            "source": f"pkg:{cur_key}",
                            "target": f"pkg:{child_name}@{child_locked_ver or 'cycle'}",
                            "constraint": child_c or "*",
                            "dependency_type": child_type,
                            "resolution_status": "resolved" if child_locked_ver else "constraint_only",
                            "resolution_source": "graph_cycle",
                        }
                    )
                    continue

                t_rec = await _resolve_entry(
                    pkg_name=child_name,
                    specifier=child_c or "",
                    dep_type=child_type,
                    env_marker=None,
                    is_direct=False,
                    depth=cur_depth + 1,
                    parent_key=cur_key,
                    path=cur_path + [f"{child_name}@{child_locked_ver}" if child_locked_ver else child_name],
                )

                proj_edges.append(
                    {
                        "source": f"pkg:{cur_key}",
                        "target": f"pkg:{t_rec['node_key']}",
                        "constraint": child_c or "*",
                        "dependency_type": child_type,
                        "resolution_status": t_rec["resolution_status"],
                        "resolution_source": t_rec["resolution_source"],
                    }
                )

                if t_rec["node_key"] not in visited_dep_keys:
                    visited_dep_keys.add(t_rec["node_key"])
                    analyzed_records.append(t_rec)
                    if t_rec["resolved_version"]:
                        expansion_queue.append(
                            (
                                t_rec["package_name"],
                                t_rec["resolved_version"],
                                cur_depth + 1,
                                t_rec["dependency_path"],
                                t_rec["node_key"],
                            )
                        )

        # 3. Version-aware OSV batch lookup
        osv_targets = [
            (rec["package_name"], rec["resolved_version"])
            for rec in analyzed_records
            if not rec["is_broken"]
        ]
        osv_results = await self.osv_client.query_batch_detailed(
            osv_targets, ecosystem=effective_eco
        )

        security_scan_complete = True
        security_scan_errors: list[str] = []
        total_vulns = 0

        for rec in analyzed_records:
            if rec["is_broken"]:
                rec["vulnerabilities_count"] = 0
                rec["vulnerabilities_json"] = []
                continue
            lookup_key = f"{rec['package_name']}@{rec['resolved_version'] or ''}"
            qres = osv_results.get(lookup_key) or osv_results.get(rec["package_name"])
            if qres and not qres.scan_complete:
                security_scan_complete = False
                if qres.error:
                    security_scan_errors.append(qres.error)
            vulns = qres.vulnerabilities if qres else []
            rec["vulnerabilities_count"] = len(vulns)
            rec["vulnerabilities_json"] = [
                {
                    "vuln_id": v.vuln_id,
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "summary": v.summary,
                    "fixed_versions": v.fixed_versions,
                    "affected_versions": v.affected_versions,
                    "affected_ranges": v.affected_ranges,
                }
                for v in vulns
            ]
            total_vulns += len(vulns)

        # 4. Build project-local DependencyGraph for cycle & depth checks
        proj_graph = DependencyGraph()
        proj_graph.add_node(root_node_id, name=name, is_root=True)
        for rec in analyzed_records:
            proj_graph.add_node(f"pkg:{rec['node_key']}", **rec)
        for edge in proj_edges:
            proj_graph.add_edge(edge["source"], edge["target"], version_constraint=edge["constraint"])

        has_cycles, cycles = detect_cycles(proj_graph)

        direct_count = sum(1 for r in analyzed_records if r["is_direct"])
        transitive_count = sum(1 for r in analyzed_records if not r["is_direct"])
        broken_count = sum(1 for r in analyzed_records if r["is_broken"])
        resolved_count = sum(1 for r in analyzed_records if r["resolution_status"] == "resolved")
        inferred_count = sum(1 for r in analyzed_records if r["resolution_status"] == "inferred")
        unresolved_count = sum(
            1
            for r in analyzed_records
            if r["resolution_status"] in ("unresolved", "constraint_only", "incompatible")
        )
        max_blast = max((r["blast_radius_score"] for r in analyzed_records), default=0.0)
        max_depth = max((r["dependency_depth"] for r in analyzed_records), default=1)

        # 5. Unified deterministic Health Score
        health_report = compute_project_health(
            analyzed_records,
            ecosystem=effective_eco,
            cycles_count=len(cycles),
            max_blast_radius_score=max_blast,
            max_dependency_depth=max_depth,
            security_scan_complete=security_scan_complete,
            security_scan_errors=security_scan_errors,
        )

        # 6. Persist Project + ProjectDependencies + Graph Snapshot
        project_dependencies: list[ProjectDependency] = []
        for rec in analyzed_records:
            project_dependencies.append(
                ProjectDependency(
                    id=uuid.uuid4(),
                    project_id=project_id,
                    package_name=rec["package_name"],
                    version_specifier=rec["version_specifier"],
                    resolved_version=rec["resolved_version"],
                    resolved_version_id=rec["resolved_version_id"],
                    resolution_status=rec["resolution_status"],
                    resolution_source=rec["resolution_source"],
                    dependency_type=rec["dependency_type"],
                    environment_marker=rec["environment_marker"],
                    latest_available_version=rec["latest_available_version"],
                    is_outdated=rec["is_outdated"],
                    parent_package_key=rec["parent_package_key"],
                    dependency_path=rec["dependency_path"],
                    vulnerabilities_json=rec["vulnerabilities_json"],
                    is_direct=rec["is_direct"],
                    is_broken=rec["is_broken"],
                    broken_reason=rec["broken_reason"],
                    vulnerabilities_count=rec["vulnerabilities_count"],
                    blast_radius_score=rec["blast_radius_score"],
                    impacted_nodes_count=rec["impacted_nodes_count"],
                    dependency_depth=rec["dependency_depth"],
                    created_at=now,
                )
            )

        graph_nodes = [
            ProjectGraphNode(
                id=root_node_id,
                label=name,
                package_name=name,
                version="root",
                is_root=True,
                is_direct=False,
                is_broken=broken_count > 0,
                resolution_status="resolved",
                resolution_source="manifest",
                vulnerabilities_count=total_vulns,
                blast_radius_score=round(max_blast, 3),
                depth=0,
            ).model_dump()
        ]
        seen_graph_nodes = {root_node_id}
        for rec in analyzed_records:
            nid = f"pkg:{rec['node_key']}"
            if nid in seen_graph_nodes:
                continue
            seen_graph_nodes.add(nid)
            graph_nodes.append(
                ProjectGraphNode(
                    id=nid,
                    label=rec["node_key"],
                    package_name=rec["package_name"],
                    version=rec["resolved_version"],
                    is_root=False,
                    is_direct=rec["is_direct"],
                    is_broken=rec["is_broken"],
                    broken_reason=rec["broken_reason"],
                    resolution_status=rec["resolution_status"],
                    resolution_source=rec["resolution_source"],
                    dependency_type=rec["dependency_type"],
                    vulnerabilities_count=rec["vulnerabilities_count"],
                    blast_radius_score=rec["blast_radius_score"],
                    depth=rec["dependency_depth"],
                ).model_dump()
            )

        graph_snapshot = {"nodes": graph_nodes, "edges": proj_edges}

        project = Project(
            id=project_id,
            name=name,
            description=f"Version-aware supply-chain analysis for {filename}",
            owner_id=owner_id,
            ecosystem=effective_eco,
            status="analyzed",
            manifest_filename=filename,
            manifest_content=content,
            total_dependencies=len(project_dependencies),
            direct_dependencies=direct_count,
            transitive_dependencies=transitive_count,
            broken_dependencies_count=broken_count,
            resolved_dependencies_count=resolved_count,
            inferred_dependencies_count=inferred_count,
            unresolved_dependencies_count=unresolved_count,
            vulnerabilities_count=total_vulns,
            max_blast_radius_score=round(max_blast, 3),
            health_score=health_report.overall_score,
            health_model_version=health_report.health_model_version,
            coverage_percent=health_report.coverage_percent,
            analysis_status=health_report.analysis_status,
            analysis_summary={
                "parsed_direct_count": len(parsed.dependencies),
                "lockfile_used": lockfile.lockfile_format if lockfile else None,
                "broken_packages": [r["node_key"] for r in analyzed_records if r["is_broken"]],
                "vulnerable_packages": [r["node_key"] for r in analyzed_records if r["vulnerabilities_count"] > 0],
                "has_cycles": has_cycles,
                "cycles_count": len(cycles),
                "security_scan_complete": security_scan_complete,
                "security_scan_errors": security_scan_errors,
                "health_breakdown": health_report.to_dict(),
                "scanned_at": now.isoformat(),
            },
            graph_snapshot=graph_snapshot,
            created_at=now,
            updated_at=now,
        )

        project.dependencies = project_dependencies
        await self.project_repo.create_project(project)
        await self.db.commit()

        saved = await self.project_repo.get_by_id(project_id)
        assert saved is not None
        return ProjectDetailResponse.model_validate(saved)

    async def get_project_graph(self, project_id: UUID) -> ProjectGraphResponse:
        """Return persisted version-aware project graph or reconstruct it cleanly."""
        project = await self.project_repo.get_by_id(project_id)
        if not project:
            raise ValueError(f"Project with ID {project_id} not found")

        if project.graph_snapshot:
            nodes = [ProjectGraphNode(**n) for n in project.graph_snapshot.get("nodes", [])]
            edges = [ProjectGraphEdge(**e) for e in project.graph_snapshot.get("edges", [])]
            return ProjectGraphResponse(
                project_id=project.id,
                project_name=project.name,
                health_score=project.health_score,
                analysis_status=project.analysis_status,
                coverage_percent=project.coverage_percent,
                nodes=nodes,
                edges=edges,
                broken_nodes_count=project.broken_dependencies_count,
                vulnerable_nodes_count=project.vulnerabilities_count,
            )

        # Fallback reconstruction for legacy projects without graph_snapshot
        root_id = f"project:{project.id}"
        nodes = [
            ProjectGraphNode(
                id=root_id,
                label=project.name,
                package_name=project.name,
                version="root",
                is_root=True,
                is_broken=project.broken_dependencies_count > 0,
                vulnerabilities_count=project.vulnerabilities_count,
                blast_radius_score=project.max_blast_radius_score,
                depth=0,
            )
        ]
        edges: list[ProjectGraphEdge] = []
        for dep in project.dependencies:
            key = f"{dep.package_name}@{dep.resolved_version}" if dep.resolved_version else dep.package_name
            nid = f"pkg:{key}"
            nodes.append(
                ProjectGraphNode(
                    id=nid,
                    label=key,
                    package_name=dep.package_name,
                    version=dep.resolved_version,
                    is_direct=dep.is_direct,
                    is_broken=dep.is_broken,
                    broken_reason=dep.broken_reason,
                    resolution_status=dep.resolution_status,
                    resolution_source=dep.resolution_source,
                    vulnerabilities_count=dep.vulnerabilities_count,
                    blast_radius_score=dep.blast_radius_score,
                    depth=dep.dependency_depth,
                )
            )
            src = f"pkg:{dep.parent_package_key}" if dep.parent_package_key else root_id
            edges.append(
                ProjectGraphEdge(
                    source=src,
                    target=nid,
                    constraint=dep.version_specifier,
                    dependency_type=dep.dependency_type,
                    resolution_status=dep.resolution_status,
                    resolution_source=dep.resolution_source,
                )
            )

        return ProjectGraphResponse(
            project_id=project.id,
            project_name=project.name,
            health_score=project.health_score,
            analysis_status=project.analysis_status,
            coverage_percent=project.coverage_percent,
            nodes=nodes,
            edges=edges,
            broken_nodes_count=project.broken_dependencies_count,
            vulnerable_nodes_count=project.vulnerabilities_count,
        )
