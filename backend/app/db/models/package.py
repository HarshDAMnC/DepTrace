"""Package and PackageVersion database models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.dependency import DependencyDeclaration

UUID_TYPE = PG_UUID(as_uuid=True).with_variant(Uuid, "sqlite")
JSON_TYPE = JSONB().with_variant(JSON, "sqlite")


class Package(Base):
    """A software package tracked by DepTrace."""

    __tablename__ = "packages"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE, primary_key=True, default=uuid.uuid4,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    homepage_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    repository_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    latest_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    versions: Mapped[list["PackageVersion"]] = relationship(
        back_populates="package",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    __table_args__ = (
        UniqueConstraint("name", "ecosystem", name="uq_packages_name_ecosystem"),
        Index("ix_packages_name_ecosystem", "name", "ecosystem"),
    )

    def __repr__(self) -> str:
        return f"<Package(name={self.name!r}, ecosystem={self.ecosystem!r})>"


class PackageVersion(Base):
    """A specific version of a package."""

    __tablename__ = "package_versions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE, primary_key=True, default=uuid.uuid4,
    )
    package_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("packages.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    release_date: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )
    metadata_json: Mapped[dict | None] = mapped_column(JSON_TYPE, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    package: Mapped["Package"] = relationship(back_populates="versions")
    declared_dependencies: Mapped[list["DependencyDeclaration"]] = relationship(
        foreign_keys="[DependencyDeclaration.source_version_id]",
        back_populates="source_version",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    __table_args__ = (
        UniqueConstraint(
            "package_id", "version", name="uq_package_versions_package_id_version",
        ),
    )

    def __repr__(self) -> str:
        return f"<PackageVersion(package_id={self.package_id!r}, version={self.version!r})>"
