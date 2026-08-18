from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, ForeignKey, Index, Integer, Numeric, String, Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, BigIntPK, INETType, JSONType, TS, UUIDType, enum_col, pk
from app.db.enums import AnomalyKind, NetEventType, Severity


class NetworkEvent(Base):
    """Append-only metadata stream from the monitor. Never contains payloads."""

    __tablename__ = "network_events"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    event_uuid: Mapped[uuid.UUID] = mapped_column(
        UUIDType, unique=True, default=uuid.uuid4, nullable=False
    )
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE")
    )
    event_type: Mapped[NetEventType] = mapped_column(
        enum_col(NetEventType, "net_event_type"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    src_ip: Mapped[str | None] = mapped_column(INETType)
    dst_ip: Mapped[str | None] = mapped_column(INETType)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))
    dst_hostname: Mapped[str | None] = mapped_column(String(255))
    bytes_sent: Mapped[int | None] = mapped_column(BigInteger)
    bytes_received: Mapped[int | None] = mapped_column(BigInteger)
    packet_count: Mapped[int | None] = mapped_column(Integer)
    batch_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    correlation_id: Mapped[uuid.UUID | None] = mapped_column(UUIDType)
    details: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    __table_args__ = (
        CheckConstraint("dst_port IS NULL OR (dst_port BETWEEN 0 AND 65535)", name="netev_port_range"),
        Index("idx_netev_time", "occurred_at"),
        Index("idx_netev_device_time", "device_id", "occurred_at"),
        Index("idx_netev_type_time", "event_type", "occurred_at"),
        Index("idx_netev_dst", "dst_ip", "dst_port"),
        Index("idx_netev_corr", "correlation_id"),
    )


class TrafficStatistic(Base):
    """Pre-aggregated per-device buckets: the baseline source for anomaly detection."""

    __tablename__ = "traffic_statistics"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    bucket_start: Mapped[datetime] = mapped_column(TS, nullable=False)
    bucket_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    bytes_sent: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    bytes_received: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    packets_sent: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    packets_received: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    connection_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_destinations: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_ports: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    top_protocols: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    __table_args__ = (
        UniqueConstraint("device_id", "bucket_start", "bucket_seconds", name="uq_traffic_bucket"),
        Index("idx_traffic_bucket", "bucket_start"),
        Index("idx_traffic_device_bucket", "device_id", "bucket_start"),
    )


class Anomaly(Base):
    __tablename__ = "anomalies"

    id: Mapped[uuid.UUID] = pk()
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE")
    )
    kind: Mapped[AnomalyKind] = mapped_column(enum_col(AnomalyKind, "anomaly_kind"), nullable=False)
    severity: Mapped[Severity] = mapped_column(enum_col(Severity, "severity"), nullable=False)
    detected_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    window_start: Mapped[datetime] = mapped_column(TS, nullable=False)
    window_end: Mapped[datetime] = mapped_column(TS, nullable=False)
    observed_value: Mapped[float | None] = mapped_column(Numeric(18, 4))
    baseline_value: Mapped[float | None] = mapped_column(Numeric(18, 4))
    deviation_sigma: Mapped[float | None] = mapped_column(Numeric(8, 3))
    threshold_used: Mapped[float | None] = mapped_column(Numeric(18, 4))
    detector: Mapped[str] = mapped_column(String(64), nullable=False)
    baseline_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confidence: Mapped[float] = mapped_column(Numeric(4, 3), default=0, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    is_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    __table_args__ = (
        Index("idx_anomalies_time", "detected_at"),
        Index("idx_anomalies_device", "device_id", "detected_at"),
        Index("idx_anomalies_kind_sev", "kind", "severity"),
    )
