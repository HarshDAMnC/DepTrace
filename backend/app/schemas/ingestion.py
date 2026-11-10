"""Pydantic v2 schemas for ingestion job API requests and responses."""

from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime
from uuid import UUID


class IngestionRequest(BaseModel):
    """Request to ingest a package from a registry."""

    package_name: str = Field(
        ..., min_length=1, max_length=255, description="Name of the package to ingest"
    )
    ecosystem: str = Field(
        ..., pattern="^(pypi|npm)$", description="Package ecosystem (pypi or npm)"
    )


class IngestionJobResponse(BaseModel):
    """API response for an ingestion job."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    job_type: str
    status: str
    payload: dict
    result_summary: dict | None = None
    attempts: int
    max_attempts: int
    error_message: str | None = None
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
