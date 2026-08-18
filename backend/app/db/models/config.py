from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, JSONType, TimestampMixin, UUIDType, pk


class ScoringConfig(Base, TimestampMixin):
    """Immutable versioned weight sets. Activating one never rewrites history."""

    __tablename__ = "scoring_config"

    id: Mapped[uuid.UUID] = pk()
    version: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    weights: Mapped[dict] = mapped_column(JSONType, nullable=False)
    thresholds: Mapped[dict] = mapped_column(JSONType, nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )

    __table_args__ = (Index("idx_scoring_active", "is_active"),)


class ToolConfig(Base, TimestampMixin):
    """Per-tool runtime settings. API keys are read from env and never stored here."""

    __tablename__ = "tool_config"

    id: Mapped[uuid.UUID] = pk()
    tool_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    timeout_ms: Mapped[int] = mapped_column(Integer, default=5000, nullable=False)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    settings: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
