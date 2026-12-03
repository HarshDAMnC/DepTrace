"""Project analysis service: parses manifests, identifies broken dependencies, scans vulnerabilities, and calculates blast radius."""

import logging
import uuid
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.package import Package, PackageVersion
from app.db.models.project import Project, ProjectDependency
from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.graph.traversal import bfs_traversal
from app.ingestion.pypi_client import PyPIClient
from app.integrations.osv_client import OSVClient
from app.parsers.manifest_parser import parse_manifest
from app.redis.client import cache_manager
from app.repositories.graph_repository import GraphRepository
from app.repositories.project_repository import ProjectRepository
from app.schemas.project import (
    AnalyzeTextRequest,
    ProjectDetailResponse,
    ProjectGraphEdge,
    ProjectGraphNode,
    ProjectGraphResponse,
)

logger = logging.getLogger(__name__)


class ProjectService:
    """Orchestrates project manifest analysis, dependency health, and blast radius calculation."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.project_repo = ProjectRepository(db)
        self.graph_repo = GraphRepository(db)
        self.pypi_client = PyPIClient()
        self.osv_client = OSVClient()

    async def analyze_project(
        self,
        name: str,
        filename: str,
        content: str,
        ecosystem: str = "pypi",
        owner_id: UUID | None = None,
    ) -> ProjectDetailResponse:
        """Parse manifest, verify dependencies, query vulnerabilities, and compute blast radius."""
        parsed = parse_manifest(filename, content)
        effective_eco = parsed.ecosystem or ecosystem

        # Build in-memory package knowledge from DB
        in_memory_graph = await self.graph_repo.build_in_memory_graph(ecosystem=effective_eco)

        # Map package names to local packages
        pkg_stmt = select(Package).where(Package.ecosystem == effective_eco)
        pkg_res = await self.db.execute(pkg_stmt)
        existing_pkgs = {p.name.lower(): p for p in pkg_res.scalars().all()}

        project_id = uuid.uuid4()
        now = datetime.now(timezone.utc)

        direct_deps = parsed.dependencies
        project_dependencies: list[ProjectDependency] = []

        total_vulns = 0
        broken_count = 0
        max_blast = 0.0

        # Query OSV for direct dependencies concurrently
        osv_targets = [(dep.name, None) for dep in direct_deps]
        vulns_map = await self.osv_client.query_batch(osv_targets, ecosystem=effective_eco)

        # Analyze each direct dependency
        for dep in direct_deps:
            is_broken = False
            broken_reason: str | None = None
            resolved_ver: str | None = None
            blast_score = 0.0
            impacted_count = 0

            # 1. Check local DB package knowledge
            local_pkg = existing_pkgs.get(dep.name.lower())
            if local_pkg:
                resolved_ver = local_pkg.latest_version
                if local_pkg.id in in_memory_graph.nodes:
                    blast_res = calculate_blast_radius(in_memory_graph, local_pkg.id)
                    blast_score = blast_res.blast_radius_score
                    impacted_count = blast_res.direct_dependents_count + blast_res.transitive_dependents_count
            else:
                # If PyPI ecosystem, check live PyPI registry if missing locally
                if effective_eco == "pypi":
                    try:
                        pypi_meta = await self.pypi_client.fetch_package_metadata(dep.name)
                        resolved_ver = pypi_meta.latest_version
                    except Exception as e:
                        is_broken = True
                        broken_reason = f"Package '{dep.name}' not found on PyPI registry: {e}"
                else:
                    resolved_ver = dep.specifier or "latest"

            # Check if specifier is syntactically invalid
            if not is_broken and dep.specifier and not any(op in dep.specifier for op in ("==", ">=", "<=", "~=", ">", "<", "^", "*")):
                # Loose specifier without operator might still be valid or broken
                pass

            # Vulnerabilities for this dependency
            dep_vulns = vulns_map.get(dep.name, [])
            vuln_count = len(dep_vulns)
            total_vulns += vuln_count

            if is_broken:
                broken_count += 1

            if blast_score > max_blast:
                max_blast = blast_score

            p_dep = ProjectDependency(
                id=uuid.uuid4(),
                project_id=project_id,
                package_name=dep.name,
                version_specifier=dep.specifier,
                resolved_version=resolved_ver,
                is_direct=True,
                is_broken=is_broken,
                broken_reason=broken_reason,
                vulnerabilities_count=vuln_count,
                blast_radius_score=round(blast_score, 3),
                impacted_nodes_count=impacted_count,
                dependency_depth=1,
                created_at=now,
            )
            project_dependencies.append(p_dep)

        # Calculate Overall Software Supply Chain Health Score (0 - 100)
        # Deduct 25 pts per broken package, up to 10 pts per vulnerable package
        vuln_deduction = sum(min(15.0, d.vulnerabilities_count * 5.0) for d in project_dependencies)
        deductions = (broken_count * 25.0) + vuln_deduction
        health_score = max(0.0, min(100.0, round(100.0 - deductions, 1)))

        project = Project(
            id=project_id,
            name=name,
            description=f"Automated supply-chain health and blast radius scan for {filename}",
            owner_id=owner_id,
            ecosystem=effective_eco,
            status="analyzed",
            manifest_filename=filename,
            manifest_content=content,
            total_dependencies=len(project_dependencies),
            direct_dependencies=len(project_dependencies),
            transitive_dependencies=0,
            broken_dependencies_count=broken_count,
            vulnerabilities_count=total_vulns,
            max_blast_radius_score=round(max_blast, 3),
            health_score=health_score,
            analysis_summary={
                "parsed_count": len(direct_deps),
                "broken_packages": [d.package_name for d in project_dependencies if d.is_broken],
                "vulnerable_packages": [d.package_name for d in project_dependencies if d.vulnerabilities_count > 0],
                "scanned_at": now.isoformat(),
            },
            created_at=now,
            updated_at=now,
        )

        project.dependencies = project_dependencies
        await self.project_repo.create_project(project)
        await self.db.commit()

        # Reload with relationships
        saved = await self.project_repo.get_by_id(project_id)
        assert saved is not None
        return ProjectDetailResponse.model_validate(saved)

    async def get_project_graph(self, project_id: UUID) -> ProjectGraphResponse:
        """Construct interactive graph payload (nodes and edges) for frontend rendering."""
        project = await self.project_repo.get_by_id(project_id)
        if not project:
            raise ValueError(f"Project with ID {project_id} not found")

        nodes: list[ProjectGraphNode] = []
        edges: list[ProjectGraphEdge] = []

        # Root node representing the uploaded project
        root_id = f"project:{str(project.id)}"
        nodes.append(
            ProjectGraphNode(
                id=root_id,
                label=project.name,
                is_root=True,
                is_broken=project.broken_dependencies_count > 0,
                vulnerabilities_count=project.vulnerabilities_count,
                blast_radius_score=project.max_blast_radius_score,
                depth=0,
                version="root",
            )
        )

        # In-memory graph for transitive edges
        in_memory_graph = await self.graph_repo.build_in_memory_graph(ecosystem=project.ecosystem)
        pkg_stmt = select(Package).where(Package.ecosystem == project.ecosystem)
        pkg_res = await self.db.execute(pkg_stmt)
        name_to_pkg = {p.name.lower(): p for p in pkg_res.scalars().all()}

        visited_node_ids = {root_id}

        for dep in project.dependencies:
            dep_node_id = f"pkg:{dep.package_name}"
            if dep_node_id not in visited_node_ids:
                visited_node_ids.add(dep_node_id)
                nodes.append(
                    ProjectGraphNode(
                        id=dep_node_id,
                        label=dep.package_name,
                        is_root=False,
                        is_broken=dep.is_broken,
                        broken_reason=dep.broken_reason,
                        vulnerabilities_count=dep.vulnerabilities_count,
                        blast_radius_score=dep.blast_radius_score,
                        depth=1,
                        version=dep.resolved_version or dep.version_specifier,
                    )
                )

            # Edge from project root -> dependency
            edges.append(
                ProjectGraphEdge(
                    source=root_id,
                    target=dep_node_id,
                    constraint=dep.version_specifier,
                )
            )

            # If dependency is known in local package graph, include transitive dependencies (up to 3 hops)
            local_pkg = name_to_pkg.get(dep.package_name.lower())
            if local_pkg and local_pkg.id in in_memory_graph.nodes:
                fwd = bfs_traversal(
                    in_memory_graph, local_pkg.id, max_depth=3, reverse=False
                )
                sub = in_memory_graph.subgraph(set(fwd["visited_nodes"]))
                for nid in fwd["visited_nodes"]:
                    if nid == local_pkg.id:
                        continue
                    t_data = in_memory_graph.get_node_data(nid)
                    t_name = t_data.get("name", str(nid))
                    t_node_id = f"pkg:{t_name}"
                    if t_node_id not in visited_node_ids:
                        visited_node_ids.add(t_node_id)
                        nodes.append(
                            ProjectGraphNode(
                                id=t_node_id,
                                label=t_name,
                                is_root=False,
                                is_broken=False,
                                vulnerabilities_count=0,
                                blast_radius_score=0.1,
                                depth=1 + fwd["node_depths"].get(nid, 1),
                                version=t_data.get("latest_version") or "transitive",
                            )
                        )
                for src_id, targets in sub.forward_adj.items():
                    s_name = in_memory_graph.get_node_data(src_id).get("name", str(src_id))
                    s_node_id = f"pkg:{s_name}"
                    for tgt_id, edge in targets.items():
                        t_name = in_memory_graph.get_node_data(tgt_id).get("name", str(tgt_id))
                        t_node_id = f"pkg:{t_name}"
                        edges.append(
                            ProjectGraphEdge(
                                source=s_node_id,
                                target=t_node_id,
                                constraint=edge.version_constraint or "transitive",
                            )
                        )

        return ProjectGraphResponse(
            project_id=project.id,
            project_name=project.name,
            health_score=project.health_score,
            nodes=nodes,
            edges=edges,
            broken_nodes_count=project.broken_dependencies_count,
            vulnerable_nodes_count=project.vulnerabilities_count,
        )
