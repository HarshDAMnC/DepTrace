"""Service layer orchestrating package metadata ingestion from registries."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models.ingestion import IngestionJob
from app.ingestion.pypi_client import (
    PackageNotFoundError,
    PyPIClient,
    PyPIClientError,
)
from app.redis.client import cache_manager
from app.repositories.ingestion_repository import IngestionRepository
from app.repositories.package_repository import PackageRepository

logger = logging.getLogger(__name__)


class IngestionService:
    """Orchestrates package metadata ingestion from registries."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.package_repo = PackageRepository(db)
        self.ingestion_repo = IngestionRepository(db)
        settings = get_settings()
        self._pypi_client = PyPIClient(
            base_url=settings.PYPI_BASE_URL,
            timeout=settings.INGESTION_TIMEOUT,
            max_concurrency=settings.INGESTION_CONCURRENCY,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def ingest_pypi_package(self, package_name: str) -> IngestionJob:
        """Ingest a package from PyPI.

        Creates an ingestion job, fetches metadata, upserts the package
        and its versions, and updates job status.

        Returns the updated ``IngestionJob`` ORM instance.
        """
        # 1. Create ingestion job
        job = await self.ingestion_repo.create_job(
            job_type="pypi_package_ingest",
            payload={"package_name": package_name, "ecosystem": "pypi"},
        )
        await self.db.flush()

        # 2. Mark job as processing
        job = await self.ingestion_repo.update_job_status(
            job_id=job.id,
            status="processing",
            started_at=datetime.now(timezone.utc),
        )

        try:
            # 3. Fetch from PyPI
            logger.info("Fetching PyPI metadata for '%s'", package_name)
            pkg_info = await self._pypi_client.fetch_package_metadata(package_name)

            # 4. Upsert package record
            package, pkg_created = await self.package_repo.upsert(
                name=pkg_info.name,
                ecosystem="pypi",
                description=pkg_info.summary,
                homepage_url=pkg_info.homepage_url,
                repository_url=pkg_info.repository_url,
                latest_version=pkg_info.latest_version,
            )
            await self.db.flush()

            # 5. Upsert versions
            versions_created = 0
            versions_skipped = 0

            for version_str, version_data in pkg_info.versions.items():
                release_date = None
                try:
                    release_date_str = version_data.get("release_date")
                    if release_date_str:
                        # PyPI dates are ISO 8601 format
                        release_date = datetime.fromisoformat(
                            release_date_str.replace("Z", "+00:00")
                        )
                        if release_date.tzinfo is None:
                            release_date = release_date.replace(tzinfo=timezone.utc)
                except (ValueError, TypeError):
                    release_date = None

                pv_obj, created = await self.package_repo.create_version_if_not_exists(
                    package_id=package.id,
                    version=version_str,
                    release_date=release_date,
                    metadata_json=version_data.get("metadata"),
                )
                if created:
                    versions_created += 1
                else:
                    versions_skipped += 1

                # 5b. Persist declared dependencies
                parsed_deps = version_data.get("parsed_dependencies", [])
                for dep in parsed_deps:
                    target_pkg, _ = await self.package_repo.upsert(
                        name=dep.package_name,
                        ecosystem="pypi",
                    )
                    dep_type = "optional" if getattr(dep, "is_optional", False) else "requires_dist"
                    await self.package_repo.create_dependency_declaration_if_not_exists(
                        source_version_id=pv_obj.id,
                        target_package_id=target_pkg.id,
                        version_constraint=getattr(dep, "version_constraint", None),
                        dependency_type=dep_type,
                    )

            # 6. Mark job completed
            result_summary = {
                "package_id": str(package.id),
                "package_name": pkg_info.name,
                "package_created": pkg_created,
                "total_versions": len(pkg_info.versions),
                "versions_created": versions_created,
                "versions_skipped": versions_skipped,
            }

            job = await self.ingestion_repo.update_job_status(
                job_id=job.id,
                status="completed",
                result_summary=result_summary,
                completed_at=datetime.now(timezone.utc),
            )

            # Invalidate graph and suggestion caches so topology reflects new edges
            await cache_manager.invalidate_prefix("graph:")
            await cache_manager.invalidate_prefix("suggest:")

            logger.info(
                "Ingestion completed for '%s': %d new versions, %d existing",
                package_name,
                versions_created,
                versions_skipped,
            )
            return job

        except PackageNotFoundError as e:
            logger.warning("Package not found: %s", e)
            job = await self.ingestion_repo.update_job_status(
                job_id=job.id,
                status="failed",
                error_message=str(e),
                completed_at=datetime.now(timezone.utc),
            )
            return job

        except PyPIClientError as e:
            logger.error(
                "PyPI client error during ingestion of '%s': %s", package_name, e
            )
            job = await self.ingestion_repo.update_job_status(
                job_id=job.id,
                status="failed",
                error_message=str(e),
                completed_at=datetime.now(timezone.utc),
            )
            return job

        except Exception as e:
            logger.exception(
                "Unexpected error during ingestion of '%s'", package_name
            )
            job = await self.ingestion_repo.update_job_status(
                job_id=job.id,
                status="failed",
                error_message=f"Unexpected error: {e!s}",
                completed_at=datetime.now(timezone.utc),
            )
            return job

        finally:
            await self._pypi_client.close()
