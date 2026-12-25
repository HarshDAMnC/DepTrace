"""Pydantic v2 schemas for asynchronous ingestion jobs."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class IngestionRequest(BaseModel):
    """Request to queue package ingestion from a registry."""

    package_name: str = Field(
        ..., min_length=1, max_length=255, description="Name of the package to ingest"
    )
    ecosystem: str = Field(
        default="pypi", pattern="^(pypi|npm)$", description="Package ecosystem (pypi or npm)"
    )
    max_depth: int = Field(
        default=1, ge=0, le=2, description="Bounded recursive dependency ingestion depth"
    )


class IngestionJobResponse(BaseModel):
    """API response for an ingestion job."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    job_type: str
    status: str
    ecosystem: str = "pypi"
    package_name: str | None = None
    attempts: int
    max_attempts: int
    error_message: str | None = None
    payload: dict
    result_summary: dict | None = None
    next_run_at: datetime | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None


class IngestionJobListResponse(BaseModel):
    """Paginated list of ingestion jobs."""

    items: list[IngestionJobResponse] = []
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 0
