"""Dependency declaration database model."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.package import Package, PackageVersion

UUID_TYPE = PG_UUID(as_uuid=True).with_variant(Uuid, "sqlite")


class DependencyDeclaration(Base):
    """Ecosystem-level dependency declaration.

    Represents:
        source_version → target_package (under a version constraint)
    Example:
        fastapi@0.115.0 requires starlette >=0.37.2
    """

    __tablename__ = "dependency_declarations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE, primary_key=True, default=uuid.uuid4
    )
    source_version_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("package_versions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_package_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("packages.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_version_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_TYPE,
        ForeignKey("package_versions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    version_constraint: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    dependency_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="requires_dist"
    )
    environment_marker: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    resolution_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="constraint_only"
    )
    resolution_source: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    source_version: Mapped["PackageVersion"] = relationship(
        foreign_keys=[source_version_id],
        back_populates="declared_dependencies",
    )
    target_package: Mapped["Package"] = relationship(
        foreign_keys=[target_package_id]
    )
    target_version: Mapped["PackageVersion | None"] = relationship(
        foreign_keys=[target_version_id]
    )

    __table_args__ = (
        Index(
            "ix_dep_declarations_source_target",
            "source_version_id",
            "target_package_id",
        ),
        Index("ix_dep_declarations_target_package_id", "target_package_id"),
        Index("ix_dep_declarations_target_version_id", "target_version_id"),
    )

    def __repr__(self) -> str:
        return (
            f"<DependencyDeclaration(source_version_id={self.source_version_id!r}, "
            f"target_package_id={self.target_package_id!r}, "
            f"constraint={self.version_constraint!r})>"
        )
