"""Repository for database-level graph operations and PostgreSQL Recursive CTEs."""

from __future__ import annotations

import logging
import time
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.dependency import DependencyDeclaration
from app.db.models.package import Package, PackageVersion
from app.graph.adjacency_list import DependencyGraph
from app.graph.blast_radius import calculate_blast_radius
from app.repositories.package_repository import PackageRepository

logger = logging.getLogger(__name__)


class GraphRepository:
    """Executes high-performance graph queries using PostgreSQL Recursive CTEs."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.package_repo = PackageRepository(db)

    async def build_in_memory_graph(
        self, ecosystem: str | None = None
    ) -> DependencyGraph:
        """Build a full or ecosystem-filtered in-memory DependencyGraph from the database."""
        graph = DependencyGraph()

        # 1. Fetch all packages using ORM (ensures consistent UUID types)
        pkg_stmt = select(Package)
        if ecosystem:
            pkg_stmt = pkg_stmt.where(Package.ecosystem == ecosystem)
        pkg_result = await self.db.execute(pkg_stmt)
        packages = pkg_result.scalars().all()

        for pkg in packages:
            graph.add_node(
                pkg.id,
                name=pkg.name,
                ecosystem=pkg.ecosystem,
                latest_version=pkg.latest_version,
            )

        # 2. Fetch all dependency declaration edges
        decl_stmt = (
            select(DependencyDeclaration)
            .options(selectinload(DependencyDeclaration.source_version))
        )
        decl_result = await self.db.execute(decl_stmt)
        declarations = decl_result.scalars().all()

        for decl in declarations:
            if decl.source_version:
                src_pkg_id = decl.source_version.package_id
                tgt_pkg_id = decl.target_package_id
                if ecosystem and (src_pkg_id not in graph.nodes or tgt_pkg_id not in graph.nodes):
                    continue
                graph.add_edge(
                    source_id=src_pkg_id,
                    target_id=tgt_pkg_id,
                    version_constraint=decl.version_constraint,
                    dependency_type=decl.dependency_type,
                )

        return graph

    async def traverse_dependencies_cte(
        self, package_id: UUID, max_depth: int = 10
    ) -> list[dict]:
        """PostgreSQL Recursive CTE for forward dependency traversal.

        Finds all packages that `package_id` depends on directly or transitively.
        Uses ARRAY-based cycle detection: ``NOT (dd.target_package_id = ANY(dt.path))``.
        """
        cte_query_pg = text(
            """
            WITH RECURSIVE dep_tree AS (
                -- Anchor member: direct dependencies of any version of package_id
                SELECT 
                    dd.target_package_id as package_id,
                    p.name as package_name,
                    p.ecosystem as ecosystem,
                    1 as depth,
                    ARRAY[dd.target_package_id] as path,
                    dd.version_constraint
                FROM dependency_declarations dd
                JOIN package_versions pv ON dd.source_version_id = pv.id
                JOIN packages p ON dd.target_package_id = p.id
                WHERE pv.package_id = :start_pkg_id

                UNION ALL

                -- Recursive member: dependencies of dependencies
                SELECT 
                    dd2.target_package_id as package_id,
                    p2.name as package_name,
                    p2.ecosystem as ecosystem,
                    dt.depth + 1 as depth,
                    dt.path || dd2.target_package_id as path,
                    dd2.version_constraint
                FROM dependency_declarations dd2
                JOIN package_versions pv2 ON dd2.source_version_id = pv2.id
                JOIN packages p2 ON dd2.target_package_id = p2.id
                JOIN dep_tree dt ON pv2.package_id = dt.package_id
                WHERE NOT (dd2.target_package_id = ANY(dt.path)) -- Cycle prevention!
                  AND dt.depth < :max_depth
            )
            SELECT DISTINCT ON (package_id) 
                package_id, 
                package_name, 
                ecosystem, 
                depth, 
                path, 
                version_constraint
            FROM dep_tree
            ORDER BY package_id, depth ASC;
            """
        )

        cte_query_sqlite = text(
            """
            WITH RECURSIVE dep_tree AS (
                SELECT 
                    dd.target_package_id as package_id,
                    p.name as package_name,
                    p.ecosystem as ecosystem,
                    1 as depth,
                    ',' || CAST(dd.target_package_id AS TEXT) || ',' as path,
                    dd.version_constraint
                FROM dependency_declarations dd
                JOIN package_versions pv ON dd.source_version_id = pv.id
                JOIN packages p ON dd.target_package_id = p.id
                WHERE pv.package_id = :start_pkg_id

                UNION ALL

                SELECT 
                    dd2.target_package_id as package_id,
                    p2.name as package_name,
                    p2.ecosystem as ecosystem,
                    dt.depth + 1 as depth,
                    dt.path || CAST(dd2.target_package_id AS TEXT) || ',' as path,
                    dd2.version_constraint
                FROM dependency_declarations dd2
                JOIN package_versions pv2 ON dd2.source_version_id = pv2.id
                JOIN packages p2 ON dd2.target_package_id = p2.id
                JOIN dep_tree dt ON pv2.package_id = dt.package_id
                WHERE dt.path NOT LIKE ('%,' || CAST(dd2.target_package_id AS TEXT) || ',%')
                  AND dt.depth < :max_depth
            )
            SELECT package_id, package_name, ecosystem, MIN(depth) as depth, version_constraint
            FROM dep_tree
            GROUP BY package_id;
            """
        )

        try:
            result = await self.db.execute(
                cte_query_pg, {"start_pkg_id": package_id, "max_depth": max_depth}
            )
            rows = result.fetchall()
            return [
                {
                    "package_id": str(r.package_id),
                    "package_name": r.package_name,
                    "ecosystem": r.ecosystem,
                    "depth": r.depth,
                    "path": [str(pid) for pid in r.path] if getattr(r, "path", None) else [],
                    "version_constraint": r.version_constraint,
                }
                for r in rows
            ]
        except Exception:
            # Fallback to SQLite CTE
            try:
                result = await self.db.execute(
                    cte_query_sqlite, {"start_pkg_id": package_id, "max_depth": max_depth}
                )
                rows = result.fetchall()
                return [
                    {
                        "package_id": str(r.package_id),
                        "package_name": r.package_name,
                        "ecosystem": r.ecosystem,
                        "depth": r.depth,
                        "path": [],
                        "version_constraint": r.version_constraint,
                    }
                    for r in rows
                ]
            except Exception as e2:
                logger.warning("Recursive CTE fallback error: %s", e2)
                g = await self.build_in_memory_graph()
                from app.graph.traversal import bfs_traversal
                bfs = bfs_traversal(g, package_id, max_depth=max_depth, reverse=False)
                return [
                    {
                        "package_id": str(nid),
                        "package_name": g.get_node_data(nid).get("name", str(nid)),
                        "ecosystem": g.get_node_data(nid).get("ecosystem", "pypi"),
                        "depth": bfs["node_depths"].get(nid, 0),
                        "path": [],
                        "version_constraint": None,
                    }
                    for nid in bfs["visited_nodes"]
                    if nid != package_id
                ]

    async def traverse_dependents_cte(
        self, package_id: UUID, max_depth: int = 10
    ) -> list[dict]:
        """PostgreSQL / SQLite Recursive CTE for reverse traversal (Blast Radius).

        Finds all packages that depend on `package_id` directly or transitively.
        """
        cte_query = text(
            """
            WITH RECURSIVE blast_tree AS (
                -- Anchor member: packages whose versions directly declare package_id as dependency
                SELECT 
                    pv.package_id as dependent_package_id,
                    p.name as package_name,
                    p.ecosystem as ecosystem,
                    1 as depth,
                    ARRAY[pv.package_id] as path
                FROM dependency_declarations dd
                JOIN package_versions pv ON dd.source_version_id = pv.id
                JOIN packages p ON pv.package_id = p.id
                WHERE dd.target_package_id = :target_pkg_id

                UNION ALL

                -- Recursive member: packages that depend on the dependents
                SELECT 
                    pv2.package_id as dependent_package_id,
                    p2.name as package_name,
                    p2.ecosystem as ecosystem,
                    bt.depth + 1 as depth,
                    bt.path || pv2.package_id as path
                FROM dependency_declarations dd2
                JOIN package_versions pv2 ON dd2.source_version_id = pv2.id
                JOIN packages p2 ON pv2.package_id = p2.id
                JOIN blast_tree bt ON dd2.target_package_id = bt.dependent_package_id
                WHERE NOT (pv2.package_id = ANY(bt.path)) -- Cycle prevention!
                  AND bt.depth < :max_depth
            )
            SELECT DISTINCT ON (dependent_package_id) 
                dependent_package_id as package_id, 
                package_name, 
                ecosystem, 
                depth, 
                path
            FROM blast_tree
            ORDER BY dependent_package_id, depth ASC;
            """
        )

        cte_query_sqlite = text(
            """
            WITH RECURSIVE blast_tree AS (
                SELECT 
                    pv.package_id as dependent_package_id,
                    p.name as package_name,
                    p.ecosystem as ecosystem,
                    1 as depth,
                    ',' || CAST(pv.package_id AS TEXT) || ',' as path
                FROM dependency_declarations dd
                JOIN package_versions pv ON dd.source_version_id = pv.id
                JOIN packages p ON pv.package_id = p.id
                WHERE dd.target_package_id = :target_pkg_id

                UNION ALL

                SELECT 
                    pv2.package_id as dependent_package_id,
                    p2.name as package_name,
                    p2.ecosystem as ecosystem,
                    bt.depth + 1 as depth,
                    bt.path || CAST(pv2.package_id AS TEXT) || ',' as path
                FROM dependency_declarations dd2
                JOIN package_versions pv2 ON dd2.source_version_id = pv2.id
                JOIN packages p2 ON pv2.package_id = p2.id
                JOIN blast_tree bt ON dd2.target_package_id = bt.dependent_package_id
                WHERE bt.path NOT LIKE ('%,' || CAST(pv2.package_id AS TEXT) || ',%')
                  AND bt.depth < :max_depth
            )
            SELECT dependent_package_id as package_id, package_name, ecosystem, MIN(depth) as depth
            FROM blast_tree
            GROUP BY dependent_package_id;
            """
        )

        try:
            result = await self.db.execute(
                cte_query, {"target_pkg_id": package_id, "max_depth": max_depth}
            )
            rows = result.fetchall()
            return [
                {
                    "package_id": str(r.package_id),
                    "package_name": r.package_name,
                    "ecosystem": r.ecosystem,
                    "depth": r.depth,
                    "path": [str(pid) for pid in r.path] if getattr(r, "path", None) else [],
                }
                for r in rows
            ]
        except Exception:
            try:
                result = await self.db.execute(
                    cte_query_sqlite, {"target_pkg_id": package_id, "max_depth": max_depth}
                )
                rows = result.fetchall()
                return [
                    {
                        "package_id": str(r.package_id),
                        "package_name": r.package_name,
                        "ecosystem": r.ecosystem,
                        "depth": r.depth,
                        "path": [],
                    }
                    for r in rows
                ]
            except Exception as e2:
                logger.warning("Reverse Recursive CTE failed: %s", e2)
                # Fallback to in-memory graph
                g = await self.build_in_memory_graph()
                from app.graph.traversal import bfs_traversal
                bfs = bfs_traversal(g, package_id, max_depth=max_depth, reverse=True)
                return [
                    {
                        "package_id": str(nid),
                        "package_name": g.get_node_data(nid).get("name", str(nid)),
                        "ecosystem": g.get_node_data(nid).get("ecosystem", "pypi"),
                        "depth": bfs["node_depths"].get(nid, 0),
                        "path": [],
                    }
                    for nid in bfs["visited_nodes"]
                    if nid != package_id
                ]

    async def compare_traversal_performance(
        self, package_id: UUID, max_depth: int = 10
    ) -> dict:
        """Compare execution speed and node discovery between Python BFS and PostgreSQL CTE."""
        # 1. Measure Python BFS
        t0 = time.perf_counter()
        g = await self.build_in_memory_graph()
        python_res = calculate_blast_radius(g, package_id, max_depth=max_depth)
        python_duration_ms = (time.perf_counter() - t0) * 1000

        # 2. Measure SQL Recursive CTE
        t1 = time.perf_counter()
        sql_res = await self.traverse_dependents_cte(package_id, max_depth=max_depth)
        sql_duration_ms = (time.perf_counter() - t1) * 1000

        python_node_ids = {str(item["id"]) for item in python_res.affected_packages}
        sql_node_ids = {str(item["package_id"]) for item in sql_res}

        return {
            "package_id": str(package_id),
            "package_name": python_res.package_name,
            "python_duration_ms": round(python_duration_ms, 3),
            "sql_duration_ms": round(sql_duration_ms, 3),
            "python_nodes_count": len(python_node_ids),
            "sql_nodes_count": len(sql_node_ids),
            "results_match": python_node_ids == sql_node_ids,
            "comparison_notes": (
                "PostgreSQL CTEs execute entirely in the database engine and avoid Python serialization overhead "
                "for large subgraphs, while in-memory Python BFS excels when the graph is already cached in memory."
            ),
        }
