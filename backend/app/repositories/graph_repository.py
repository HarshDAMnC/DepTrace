"""Repository for database-level version-aware graph construction and Recursive CTEs."""

from __future__ import annotations

import logging
import time
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.dependency import DependencyDeclaration
from app.db.models.governance import GraphRevision
from app.db.models.package import Package, PackageVersion
from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.parsers.version_resolver import resolve_dependency_version
from app.repositories.package_repository import PackageRepository

logger = logging.getLogger(__name__)


class GraphRepository:
    """Builds version-aware dependency graphs and runs version-level Recursive CTEs."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.package_repo = PackageRepository(db)

    async def get_graph_revision(self, ecosystem: str = "pypi") -> int:
        """Return current monotonic revision for an ecosystem (default 1)."""
        eco = ecosystem.lower()
        if eco == "all":
            res = await self.db.execute(select(GraphRevision))
            revs = res.scalars().all()
            return sum(r.revision for r in revs) or 1
        res = await self.db.execute(
            select(GraphRevision).where(GraphRevision.ecosystem == eco)
        )
        row = res.scalar_one_or_none()
        return row.revision if row else 1

    async def bump_graph_revision(self, ecosystem: str = "pypi") -> int:
        """Increment ecosystem graph revision after ingestion or edge updates."""
        eco = ecosystem.lower()
        res = await self.db.execute(
            select(GraphRevision).where(GraphRevision.ecosystem == eco)
        )
        row = res.scalar_one_or_none()
        if row is None:
            row = GraphRevision(ecosystem=eco, revision=2)
            self.db.add(row)
        else:
            row.revision += 1
        await self.db.flush()
        return row.revision

    async def resolve_version_node_id(self, identifier: UUID) -> tuple[UUID | None, str | None]:
        """Resolve either a PackageVersion.id or a Package.id to a PackageVersion.id + ecosystem."""
        pv_res = await self.db.execute(
            select(PackageVersion, Package.ecosystem)
            .join(Package, PackageVersion.package_id == Package.id)
            .where(PackageVersion.id == identifier)
        )
        pv_row = pv_res.first()
        if pv_row:
            return pv_row[0].id, pv_row[1]

        # Fall back to Package.id -> latest_version or newest created PackageVersion
        pkg_res = await self.db.execute(select(Package).where(Package.id == identifier))
        pkg = pkg_res.scalar_one_or_none()
        if not pkg:
            return None, None

        vers_res = await self.db.execute(
            select(PackageVersion)
            .where(PackageVersion.package_id == pkg.id)
            .order_by(PackageVersion.created_at.desc())
        )
        versions = list(vers_res.scalars().all())
        if not versions:
            return None, pkg.ecosystem
        if pkg.latest_version:
            for v in versions:
                if v.version == pkg.latest_version:
                    return v.id, pkg.ecosystem
        return versions[0].id, pkg.ecosystem

    async def build_in_memory_graph(
        self, ecosystem: str | None = None
    ) -> DependencyGraph:
        """Build a version-aware DependencyGraph where nodes are exact PackageVersion IDs.

        Avoids collapsing distinct releases (e.g. fastapi@0.100.0 vs fastapi@0.115.0)
        into one generic package node and preserves multi-edges.
        """
        graph = DependencyGraph()

        # 1. Load packages + versions in two scoped queries (no N+1)
        pkg_stmt = select(Package)
        if ecosystem and ecosystem.lower() != "all":
            pkg_stmt = pkg_stmt.where(Package.ecosystem == ecosystem.lower())
        pkg_rows = (await self.db.execute(pkg_stmt)).scalars().all()
        pkg_map: dict[UUID, Package] = {p.id: p for p in pkg_rows}

        if not pkg_map:
            return graph

        ver_stmt = select(PackageVersion).where(
            PackageVersion.package_id.in_(list(pkg_map.keys()))
        )
        ver_rows = (await self.db.execute(ver_stmt)).scalars().all()

        # Map package_id -> {version_str: PackageVersion}
        pkg_versions_by_pkg: dict[UUID, dict[str, PackageVersion]] = {}
        ver_map: dict[UUID, PackageVersion] = {}

        for pv in ver_rows:
            pkg = pkg_map.get(pv.package_id)
            if not pkg:
                continue
            ver_map[pv.id] = pv
            pkg_versions_by_pkg.setdefault(pkg.id, {})[pv.version] = pv
            graph.add_node(
                pv.id,
                package_id=str(pkg.id),
                version_id=str(pv.id),
                name=pkg.name,
                version=pv.version,
                label=f"{pkg.name}@{pv.version}",
                ecosystem=pkg.ecosystem,
                latest_version=pkg.latest_version,
                resolution_status="resolved",
                resolution_source="registry_metadata",
            )

        # 2. Load scoped dependency declarations originating from versions in this scope
        decl_stmt = select(DependencyDeclaration).where(
            DependencyDeclaration.source_version_id.in_(list(ver_map.keys()))
        )
        declarations = (await self.db.execute(decl_stmt)).scalars().all()

        for decl in declarations:
            src_pv = ver_map.get(decl.source_version_id)
            tgt_pkg = pkg_map.get(decl.target_package_id)
            if not src_pv or not tgt_pkg:
                continue

            tgt_node_id: UUID | str | None = decl.target_version_id
            edge_status = decl.resolution_status or "resolved"
            edge_source = decl.resolution_source

            if tgt_node_id and tgt_node_id in graph.nodes:
                pass
            else:
                # Infer target version within available versions if target_version_id wasn't persisted yet
                cand_versions = pkg_versions_by_pkg.get(tgt_pkg.id, {})
                outcome = resolve_dependency_version(
                    constraint=decl.version_constraint,
                    available_versions=cand_versions.keys(),
                    ecosystem=tgt_pkg.ecosystem,
                )
                if outcome.resolved_version and outcome.resolved_version in cand_versions:
                    tgt_node_id = cand_versions[outcome.resolved_version].id
                    edge_status = outcome.resolution_status
                    edge_source = outcome.resolution_source
                else:
                    # Keep unresolved/constraint-only target visible without fabricating a version
                    tgt_node_id = f"unresolved:{tgt_pkg.ecosystem}:{tgt_pkg.name}:{decl.version_constraint or '*'}"
                    edge_status = outcome.resolution_status
                    edge_source = outcome.resolution_source
                    graph.add_node(
                        tgt_node_id,
                        package_id=str(tgt_pkg.id),
                        version_id=None,
                        name=tgt_pkg.name,
                        version=None,
                        label=f"{tgt_pkg.name} ({decl.version_constraint or 'unresolved'})",
                        ecosystem=tgt_pkg.ecosystem,
                        latest_version=tgt_pkg.latest_version,
                        resolution_status=edge_status,
                        resolution_source=edge_source,
                        is_unresolved=True,
                    )

            graph.add_edge(
                source_id=src_pv.id,
                target_id=tgt_node_id,
                version_constraint=decl.version_constraint,
                dependency_type=decl.dependency_type,
                environment_marker=decl.environment_marker,
                resolution_status=edge_status,
                resolution_source=edge_source,
            )

        return graph

    async def traverse_dependents_cte(
        self, version_id: UUID, max_depth: int = 10
    ) -> list[dict]:
        """Version-aware reverse Recursive CTE (Blast Radius) over PackageVersion nodes.

        Traverses `dependency_declarations.target_version_id -> source_version_id`.
        """
        cte_query_pg = text(
            """
            WITH RECURSIVE blast_tree AS (
                SELECT
                    dd.source_version_id AS version_id,
                    p.id AS package_id,
                    p.name AS package_name,
                    pv.version AS version,
                    p.ecosystem AS ecosystem,
                    1 AS depth,
                    ARRAY[dd.source_version_id] AS path
                FROM dependency_declarations dd
                JOIN package_versions pv ON dd.source_version_id = pv.id
                JOIN packages p ON pv.package_id = p.id
                WHERE dd.target_version_id = :target_ver_id

                UNION ALL

                SELECT
                    dd2.source_version_id AS version_id,
                    p2.id AS package_id,
                    p2.name AS package_name,
                    pv2.version AS version,
                    p2.ecosystem AS ecosystem,
                    bt.depth + 1 AS depth,
                    bt.path || dd2.source_version_id AS path
                FROM dependency_declarations dd2
                JOIN package_versions pv2 ON dd2.source_version_id = pv2.id
                JOIN packages p2 ON pv2.package_id = p2.id
                JOIN blast_tree bt ON dd2.target_version_id = bt.version_id
                WHERE NOT (dd2.source_version_id = ANY(bt.path))
                  AND bt.depth < :max_depth
            )
            SELECT DISTINCT ON (version_id)
                version_id,
                package_id,
                package_name,
                version,
                ecosystem,
                depth,
                path
            FROM blast_tree
            ORDER BY version_id, depth ASC;
            """
        )

        cte_query_sqlite = text(
            """
            WITH RECURSIVE blast_tree AS (
                SELECT
                    dd.source_version_id AS version_id,
                    p.id AS package_id,
                    p.name AS package_name,
                    pv.version AS version,
                    p.ecosystem AS ecosystem,
                    1 AS depth,
                    ',' || CAST(dd.source_version_id AS TEXT) || ',' AS path
                FROM dependency_declarations dd
                JOIN package_versions pv ON dd.source_version_id = pv.id
                JOIN packages p ON pv.package_id = p.id
                WHERE dd.target_version_id = :target_ver_id

                UNION ALL

                SELECT
                    dd2.source_version_id AS version_id,
                    p2.id AS package_id,
                    p2.name AS package_name,
                    pv2.version AS version,
                    p2.ecosystem AS ecosystem,
                    bt.depth + 1 AS depth,
                    bt.path || CAST(dd2.source_version_id AS TEXT) || ',' AS path
                FROM dependency_declarations dd2
                JOIN package_versions pv2 ON dd2.source_version_id = pv2.id
                JOIN packages p2 ON pv2.package_id = p2.id
                JOIN blast_tree bt ON dd2.target_version_id = bt.version_id
                WHERE bt.path NOT LIKE ('%,' || CAST(dd2.source_version_id AS TEXT) || ',%')
                  AND bt.depth < :max_depth
            )
            SELECT version_id, package_id, package_name, version, ecosystem, MIN(depth) AS depth
            FROM blast_tree
            GROUP BY version_id;
            """
        )

        try:
            result = await self.db.execute(
                cte_query_pg, {"target_ver_id": version_id, "max_depth": max_depth}
            )
            rows = result.fetchall()
            return [
                {
                    "version_id": str(r.version_id),
                    "package_id": str(r.package_id),
                    "package_name": r.package_name,
                    "version": r.version,
                    "ecosystem": r.ecosystem,
                    "depth": r.depth,
                }
                for r in rows
            ]
        except Exception:
            try:
                result = await self.db.execute(
                    cte_query_sqlite, {"target_ver_id": version_id, "max_depth": max_depth}
                )
                rows = result.fetchall()
                return [
                    {
                        "version_id": str(r.version_id),
                        "package_id": str(r.package_id),
                        "package_name": r.package_name,
                        "version": r.version,
                        "ecosystem": r.ecosystem,
                        "depth": r.depth,
                    }
                    for r in rows
                ]
            except Exception as exc:
                logger.warning("Version-aware CTE fallback triggered: %s", exc)
                g = await self.build_in_memory_graph()
                res = calculate_blast_radius(g, version_id, max_depth=max_depth)
                return [
                    {
                        "version_id": str(item["id"]),
                        "package_id": g.get_node_data(UUID(item["id"])).get("package_id", item["id"]),
                        "package_name": item["name"],
                        "version": item.get("version"),
                        "ecosystem": item["ecosystem"],
                        "depth": item["depth"],
                    }
                    for item in res.affected_packages
                ]

    async def compare_traversal_performance(
        self, identifier: UUID, max_depth: int = 10
    ) -> dict:
        """Fair benchmark measuring graph load time separately from Python BFS vs SQL CTE."""
        version_id, ecosystem = await self.resolve_version_node_id(identifier)
        if not version_id:
            return {
                "package_id": str(identifier),
                "package_name": str(identifier),
                "graph_build_ms": 0.0,
                "python_duration_ms": 0.0,
                "sql_duration_ms": 0.0,
                "python_nodes_count": 0,
                "sql_nodes_count": 0,
                "results_match": True,
                "comparison_notes": "Target package version not found.",
            }

        # 1. Measure graph loading separately
        t_build_start = time.perf_counter()
        g = await self.build_in_memory_graph(ecosystem=ecosystem)
        graph_build_ms = (time.perf_counter() - t_build_start) * 1000

        # 2. Measure pure in-memory Python reverse BFS traversal
        t_py_start = time.perf_counter()
        python_res = calculate_blast_radius(g, version_id, max_depth=max_depth)
        python_duration_ms = (time.perf_counter() - t_py_start) * 1000

        # 3. Measure PostgreSQL/SQLite Recursive CTE traversal
        t_sql_start = time.perf_counter()
        sql_res = await self.traverse_dependents_cte(version_id, max_depth=max_depth)
        sql_duration_ms = (time.perf_counter() - t_sql_start) * 1000

        python_node_ids = {str(item["id"]) for item in python_res.affected_packages}
        sql_node_ids = {str(item["version_id"]) for item in sql_res}

        return {
            "package_id": str(version_id),
            "package_name": f"{python_res.package_name}@{python_res.package_version}"
            if python_res.package_version
            else python_res.package_name,
            "graph_build_ms": round(graph_build_ms, 3),
            "python_duration_ms": round(python_duration_ms, 3),
            "sql_duration_ms": round(sql_duration_ms, 3),
            "python_nodes_count": len(python_node_ids),
            "sql_nodes_count": len(sql_node_ids),
            "results_match": python_node_ids == sql_node_ids,
            "comparison_notes": (
                f"Graph loading took {graph_build_ms:.2f}ms (measured separately). "
                "Python BFS ran on the prebuilt version-aware adjacency list; "
                "SQL Recursive CTE ran directly in the database over package_versions."
            ),
        }
