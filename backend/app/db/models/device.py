from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Numeric, SmallInteger, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, BigIntPK, INETType, JSONType, TS, TimestampMixin, UUIDType, enum_col, pk
from app.db.enums import DeviceStatus, RiskBand


class Device(Base, TimestampMixin):
    __tablename__ = "devices"

    id: Mapped[uuid.UUID] = pk()
    mac_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(128))
    hostname: Mapped[str | None] = mapped_column(String(255))
    last_ip: Mapped[str | None] = mapped_column(INETType)
    device_type: Mapped[str | None] = mapped_column(String(64))
    os_guess: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[DeviceStatus] = mapped_column(
        enum_col(DeviceStatus, "device_status"), default=DeviceStatus.UNKNOWN, nullable=False
    )
    is_authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    risk_score: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    risk_band: Mapped[RiskBand] = mapped_column(
        enum_col(RiskBand, "risk_band"), default=RiskBand.UNKNOWN, nullable=False
    )
    risk_confidence: Mapped[float] = mapped_column(Numeric(4, 3), default=0, nullable=False)
    risk_updated_at: Mapped[datetime | None] = mapped_column(TS)
    first_seen_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)

    observations: Mapped[list["DeviceObservation"]] = relationship(
        back_populates="device", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("idx_devices_last_seen", "last_seen_at"),
        Index("idx_devices_risk", "risk_score", "risk_band"),
        Index("idx_devices_status", "status"),
    )

    @property
    def display_name(self) -> str:
        return self.hostname or f"{self.vendor or 'unknown'}-{self.mac_hash[:6]}"


class DeviceObservation(Base):
    __tablename__ = "device_observations"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    observed_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(INETType)
    interface: Mapped[str | None] = mapped_column(String(32))
    signal_source: Mapped[str] = mapped_column(String(32), nullable=False)
    rtt_ms: Mapped[float | None] = mapped_column(Numeric(8, 2))
    is_new_device: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    batch_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    raw_metadata: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)

    device: Mapped[Device] = relationship(back_populates="observations")

    __table_args__ = (
        Index("idx_devobs_device_time", "device_id", "observed_at"),
        Index("idx_devobs_time", "observed_at"),
        Index("idx_devobs_batch", "batch_id"),
    )
