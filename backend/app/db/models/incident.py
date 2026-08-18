from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean, CheckConstraint, ForeignKey, Index, Integer, Numeric, SmallInteger, String, Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import TS, Base, TimestampMixin, UUIDType, enum_col, pk
from app.db.enums import AlertStatus, IncidentStatus, Severity


class Incident(Base, TimestampMixin):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = pk()
    reference: Mapped[str] = mapped_column(String(24), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[IncidentStatus] = mapped_column(
        enum_col(IncidentStatus, "incident_status"), default=IncidentStatus.OPEN, nullable=False
    )
    severity: Mapped[Severity] = mapped_column(enum_col(Severity, "severity"), nullable=False)
    risk_score: Mapped[int | None] = mapped_column(SmallInteger)
    confidence: Mapped[float] = mapped_column(Numeric(4, 3), default=0, nullable=False)
    correlation_rule: Mapped[str] = mapped_column(String(64), nullable=False)
    correlation_key: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    primary_device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL")
    )
    event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_event_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    last_event_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(TS)
    resolution_note: Mapped[str | None] = mapped_column(Text)

    events: Mapped[list["IncidentEvent"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="IncidentEvent.sequence_no"
    )

    __table_args__ = (
        CheckConstraint("risk_score IS NULL OR (risk_score BETWEEN 0 AND 100)", name="incident_score_range"),
        Index("idx_incidents_status_time", "status", "created_at"),
        Index("idx_incidents_severity", "severity", "created_at"),
        Index("idx_incidents_device", "primary_device_id"),
        Index("idx_incidents_corrkey", "correlation_key", "status"),
    )


class IncidentEvent(Base):
    """Polymorphic link table. `relation` is fixed at 'potentially_related' by design."""

    __tablename__ = "incident_events"

    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    relation: Mapped[str] = mapped_column(String(64), default="potentially_related", nullable=False)
    relation_basis: Mapped[str] = mapped_column(String(64), nullable=False)
    relation_score: Mapped[float] = mapped_column(Numeric(4, 3), default=0, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    incident: Mapped[Incident] = relationship(back_populates="events")

    __table_args__ = (
        UniqueConstraint("incident_id", "source_type", "source_id", name="uq_incident_source"),
        Index("idx_incev_incident", "incident_id", "sequence_no"),
        Index("idx_incev_source", "source_type", "source_id"),
        Index("idx_incev_time", "occurred_at"),
    )


class Alert(Base, TimestampMixin):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = pk()
    severity: Mapped[Severity] = mapped_column(enum_col(Severity, "severity"), nullable=False)
    status: Mapped[AlertStatus] = mapped_column(
        enum_col(AlertStatus, "alert_status"), default=AlertStatus.NEW, nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[uuid.UUID | None] = mapped_column(UUIDType)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="CASCADE")
    )
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL")
    )
    channel: Mapped[str] = mapped_column(String(32), default="dashboard", nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(TS)
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(TS)
    dismissal_reason: Mapped[str | None] = mapped_column(Text)
    dedup_key: Mapped[str | None] = mapped_column(String(255))
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    __table_args__ = (
        Index("idx_alerts_status_time", "status", "created_at"),
        Index("idx_alerts_severity", "severity", "created_at"),
        Index("idx_alerts_dedup", "dedup_key", "status"),
    )
