"""Pydantic v2 schemas for package-related API requests and responses."""

from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime
from uuid import UUID


class PackageBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    ecosystem: str = Field(..., pattern="^(pypi|npm)$")


class PackageResponse(BaseModel):
    """API response for a package."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    ecosystem: str
    description: str | None = None
    homepage_url: str | None = None
    repository_url: str | None = None
    latest_version: str | None = None
    created_at: datetime
    updated_at: datetime


class PackageVersionResponse(BaseModel):
    """API response for a package version."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    package_id: UUID
    version: str
    release_date: datetime | None = None
    metadata_json: dict | None = None
    created_at: datetime


class PackageDetailResponse(PackageResponse):
    """Package with its versions."""

    versions: list[PackageVersionResponse] = []


class PackageSearchParams(BaseModel):
    """Query parameters for package search."""

    query: str = Field("", max_length=255)
    ecosystem: str | None = Field(None, pattern="^(pypi|npm)$")
    page: int = Field(1, ge=1)
    page_size: int = Field(20, ge=1, le=100)


class PaginatedResponse(BaseModel):
    """Generic paginated response."""

    items: list = []
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 0


class PackageListResponse(BaseModel):
    """Paginated list of packages."""

    items: list[PackageResponse] = []
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 0


class PackageSuggestion(BaseModel):
    """Autocomplete suggestion item for OSV radar and blast simulator."""

    name: str
    ecosystem: str
    latest_version: str | None = None
    in_graph: bool = False
    package_id: str | None = None
    description: str | None = None


class PackageSuggestResponse(BaseModel):
    """List of ranked package suggestions."""

    query: str
    ecosystem: str
    suggestions: list[PackageSuggestion] = []
