"""Service layer orchestrating durable asynchronous package ingestion."""

from __future__ import annotations

import logging
from collections import deque
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models.ingestion import IngestionJob
from app.ingestion.pypi_client import (
    PackageNotFoundError,
    PyPIClient,
    PyPIClientError,
)
from app.integrations.npm_client import NpmClient, NpmClientError, NpmPackageNotFoundError
from app.parsers.version_resolver import resolve_dependency_version
from app.redis.client import cache_manager
from app.repositories.graph_repository import GraphRepository
from app.repositories.ingestion_repository import IngestionRepository
from app.repositories.package_repository import PackageRepository

logger = logging.getLogger(__name__)

MAX_INGEST_PACKAGES_PER_JOB = 15


class IngestionService:
    """Orchestrates queueing and worker execution of package ingestion jobs."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.package_repo = PackageRepository(db)
        self.ingestion_repo = IngestionRepository(db)
        self.graph_repo = GraphRepository(db)
        settings = get_settings()
        self._pypi_client = PyPIClient(
            base_url=settings.PYPI_BASE_URL,
            timeout=settings.INGESTION_TIMEOUT,
            max_concurrency=settings.INGESTION_CONCURRENCY,
        )
        self._npm_client = NpmClient(timeout=float(settings.INGESTION_TIMEOUT))

    async def enqueue_package_ingestion(
        self,
        package_name: str,
        ecosystem: str = "pypi",
        max_depth: int = 1,
        requested_by_id: UUID | None = None,
    ) -> tuple[IngestionJob, bool]:
        """Queue a durable ingestion job in PostgreSQL (deduplicating active jobs)."""
        clean_name = package_name.strip().lower()
        eco = ecosystem.lower()
        existing = await self.ingestion_repo.find_active_duplicate(clean_name, eco)
        if existing:
            return existing, True

        job_type = "pypi_package_ingest" if eco == "pypi" else "npm_package_ingest"
        job = await self.ingestion_repo.create_job(
            job_type=job_type,
            payload={
                "package_name": clean_name,
                "ecosystem": eco,
                "max_depth": max(0, min(2, max_depth)),
            },
            ecosystem=eco,
            package_name=clean_name,
            idempotency_key=f"{eco}:{clean_name}",
            requested_by_id=requested_by_id,
            status="queued",
            max_attempts=3,
        )
        return job, False

    async def process_job(self, job: IngestionJob) -> IngestionJob:
        """Execute a claimed ingestion job (called by the durable worker)."""
        payload = job.payload or {}
        pkg_name = payload.get("package_name") or job.package_name or ""
        eco = (payload.get("ecosystem") or job.ecosystem or "pypi").lower()
        max_depth = int(payload.get("max_depth", 1))

        try:
            if eco == "pypi":
                summary = await self._execute_pypi_ingestion(
                    pkg_name, max_depth=max_depth
                )
            elif eco == "npm":
                summary = await self._execute_npm_ingestion(
                    pkg_name, max_depth=max_depth
                )
            else:
                updated = await self.ingestion_repo.mark_retry_or_failed(
                    job.id,
                    f"Unsupported ecosystem '{eco}'",
                    permanent=True,
                )
                return updated or job

            # Bump monotonic graph revision & invalidate caches
            revision = await self.graph_repo.bump_graph_revision(eco)
            summary["graph_revision"] = revision
            await self._invalidate_caches(eco, pkg_name)

            updated = await self.ingestion_repo.mark_succeeded(job.id, summary)
            return updated or job

        except (PackageNotFoundError, NpmPackageNotFoundError) as exc:
            logger.warning("Permanent ingestion failure for %s: %s", pkg_name, exc)
            updated = await self.ingestion_repo.mark_retry_or_failed(
                job.id, str(exc), permanent=True
            )
            return updated or job

        except (PyPIClientError, NpmClientError) as exc:
            logger.warning("Transient registry error ingesting %s: %s", pkg_name, exc)
            updated = await self.ingestion_repo.mark_retry_or_failed(
                job.id, str(exc), permanent=False
            )
            return updated or job

        except Exception as exc:
            logger.exception("Unexpected error during ingestion of '%s'", pkg_name)
            updated = await self.ingestion_repo.mark_retry_or_failed(
                job.id, f"Unexpected error: {exc!s}", permanent=False
            )
            return updated or job

        finally:
            await self._pypi_client.close()

    async def _invalidate_caches(self, ecosystem: str, package_name: str) -> None:
        await cache_manager.invalidate_prefix("graph:")
        await cache_manager.invalidate_prefix("suggest:")
        await cache_manager.invalidate_prefix(f"pkg_versions:{ecosystem}:")
        await cache_manager.invalidate_prefix(f"registry:meta:v2:{ecosystem}:{package_name.lower()}")

    async def _execute_pypi_ingestion(
        self, root_name: str, max_depth: int = 1
    ) -> dict:
        """Bounded breadth-first PyPI ingestion preserving version-specific edges."""
        queue: deque[tuple[str, int]] = deque([(root_name.strip().lower(), 0)])
        seen: set[str] = set()
        root_summary: dict | None = None
        total_versions_created = 0
        total_edges_created = 0

        while queue and len(seen) < MAX_INGEST_PACKAGES_PER_JOB:
            pkg_name, depth = queue.popleft()
            if pkg_name in seen:
                continue
            seen.add(pkg_name)

            try:
                pkg_info = await self._pypi_client.fetch_package_metadata(pkg_name)
            except PackageNotFoundError:
                if depth == 0:
                    raise
                continue

            package, pkg_created = await self.package_repo.upsert(
                name=pkg_info.name.lower(),
                ecosystem="pypi",
                description=pkg_info.summary,
                homepage_url=pkg_info.homepage_url,
                repository_url=pkg_info.repository_url,
                latest_version=pkg_info.latest_version,
            )
            await self.db.flush()

            versions_created = 0
            versions_skipped = 0
            # Prioritize latest version first + up to 10 most recent versions for scalability
            ver_items = list(pkg_info.versions.items())
            if len(ver_items) > 15:
                latest_k = pkg_info.latest_version
                tail = ver_items[-14:]
                if latest_k and latest_k in pkg_info.versions and not any(k == latest_k for k, _ in tail):
                    tail.append((latest_k, pkg_info.versions[latest_k]))
                ver_items = tail

            for version_str, version_data in ver_items:
                pv_obj, created = await self.package_repo.create_version_if_not_exists(
                    package_id=package.id,
                    version=version_str,
                    metadata_json=version_data.get("metadata"),
                )
                if created:
                    versions_created += 1
                    total_versions_created += 1
                else:
                    versions_skipped += 1

                for dep in version_data.get("parsed_dependencies", []):
                    dep_name = dep.package_name.lower()
                    target_pkg, _ = await self.package_repo.upsert(
                        name=dep_name, ecosystem="pypi"
                    )
                    dep_type = "optional" if getattr(dep, "is_optional", False) else "runtime"

                    # Link target_version_id when target versions are known locally
                    existing_tgt = await self.package_repo.get_by_id(target_pkg.id)
                    cand_map = {v.version: v.id for v in (existing_tgt.versions if existing_tgt else [])}
                    outcome = resolve_dependency_version(
                        constraint=getattr(dep, "version_constraint", None),
                        available_versions=cand_map.keys(),
                        ecosystem="pypi",
                    )
                    tgt_ver_id = cand_map.get(outcome.resolved_version) if outcome.resolved_version else None

                    _, decl_created = await self.package_repo.create_dependency_declaration_if_not_exists(
                        source_version_id=pv_obj.id,
                        target_package_id=target_pkg.id,
                        target_version_id=tgt_ver_id,
                        version_constraint=getattr(dep, "version_constraint", None),
                        dependency_type=dep_type,
                        resolution_status=outcome.resolution_status if tgt_ver_id else "constraint_only",
                        resolution_source=outcome.resolution_source if tgt_ver_id else "unavailable",
                    )
                    if decl_created:
                        total_edges_created += 1

                    if (
                        depth < max_depth
                        and dep_type != "optional"
                        and dep_name not in seen
                        and len(seen) + len(queue) < MAX_INGEST_PACKAGES_PER_JOB
                    ):
                        queue.append((dep_name, depth + 1))

            if depth == 0:
                root_summary = {
                    "package_id": str(package.id),
                    "package_name": package.name,
                    "package_created": pkg_created,
                    "versions_created": versions_created,
                    "versions_skipped": versions_skipped,
                }

        assert root_summary is not None
        root_summary["packages_processed"] = len(seen)
        root_summary["total_versions_created"] = total_versions_created
        root_summary["edges_created"] = total_edges_created
        return root_summary

    async def _execute_npm_ingestion(
        self, root_name: str, max_depth: int = 1
    ) -> dict:
        """Bounded npm registry ingestion preserving version-specific edges."""
        meta = await self._npm_client.fetch_package_metadata(root_name)
        package, pkg_created = await self.package_repo.upsert(
            name=meta.name.lower(),
            ecosystem="npm",
            description=meta.summary,
            homepage_url=meta.homepage_url,
            repository_url=meta.repository_url,
            latest_version=meta.latest_version,
        )
        await self.db.flush()

        versions_created = 0
        edges_created = 0
        for ver_str, vdata in meta.versions.items():
            pv_obj, created = await self.package_repo.create_version_if_not_exists(
                package_id=package.id, version=ver_str, metadata_json={}
            )
            if created:
                versions_created += 1

            for dep_name, constraint in (vdata.get("dependencies") or {}).items():
                target_pkg, _ = await self.package_repo.upsert(
                    name=dep_name.lower(), ecosystem="npm"
                )
                _, d_created = await self.package_repo.create_dependency_declaration_if_not_exists(
                    source_version_id=pv_obj.id,
                    target_package_id=target_pkg.id,
                    version_constraint=str(constraint),
                    dependency_type="runtime",
                    resolution_status="constraint_only",
                    resolution_source="unavailable",
                )
                if d_created:
                    edges_created += 1

        return {
            "package_id": str(package.id),
            "package_name": package.name,
            "package_created": pkg_created,
            "versions_created": versions_created,
            "edges_created": edges_created,
            "packages_processed": 1,
        }
