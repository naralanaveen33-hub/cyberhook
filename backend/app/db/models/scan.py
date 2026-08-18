from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean, CheckConstraint, ForeignKey, Index, Integer, Numeric, SmallInteger, String, Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import (
    TS, Base, INETType, JSONType, StrArrayType, TimestampMixin, UUIDType, enum_col, pk,
)
from app.db.enums import GatewayAction, RiskBand, ScanStatus, Severity, SignalKind, ThreatCategory


class UrlScan(Base, TimestampMixin):
    __tablename__ = "url_scans"

    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    url_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    normalised_url: Mapped[str] = mapped_column(Text, nullable=False)
    scheme: Mapped[str] = mapped_column(String(8), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    registered_domain: Mapped[str | None] = mapped_column(String(255))
    tld: Mapped[str | None] = mapped_column(String(32))
    resolved_ip: Mapped[str | None] = mapped_column(INETType)
    status: Mapped[ScanStatus] = mapped_column(
        enum_col(ScanStatus, "scan_status"), default=ScanStatus.PENDING, nullable=False
    )
    risk_score: Mapped[int | None] = mapped_column(SmallInteger)
    raw_score: Mapped[float | None] = mapped_column(Numeric(8, 3))  # uncapped, for tie-breaks
    risk_band: Mapped[RiskBand] = mapped_column(
        enum_col(RiskBand, "risk_band"), default=RiskBand.UNKNOWN, nullable=False
    )
    confidence: Mapped[float] = mapped_column(Numeric(4, 3), default=0, nullable=False)
    evidence_coverage: Mapped[float] = mapped_column(Numeric(4, 3), default=0, nullable=False)
    scoring_version: Mapped[str] = mapped_column(String(32), nullable=False, default="v1.0.0")
    final_url: Mapped[str | None] = mapped_column(Text)
    redirect_count: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    http_status: Mapped[int | None] = mapped_column(SmallInteger)
    gateway_action: Mapped[GatewayAction] = mapped_column(
        enum_col(GatewayAction, "gateway_action"), default=GatewayAction.NONE, nullable=False
    )
    gateway_acted_at: Mapped[datetime | None] = mapped_column(TS)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_detail: Mapped[str | None] = mapped_column(Text)
    unavailable: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    requested_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(TS)

    features: Mapped["UrlFeature | None"] = relationship(
        back_populates="scan", cascade="all, delete-orphan", uselist=False
    )
    signals: Mapped[list["SecuritySignal"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    detections: Mapped[list["ThreatDetection"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint("risk_score IS NULL OR (risk_score BETWEEN 0 AND 100)", name="scan_score_range"),
        Index("idx_scans_urlhash_time", "url_hash", "created_at"),
        Index("idx_scans_domain", "registered_domain"),
        Index("idx_scans_band_time", "risk_band", "created_at"),
        Index("idx_scans_user_time", "user_id", "created_at"),
        Index("idx_scans_status", "status"),
    )


class UrlFeature(Base):
    """Raw extracted facts. Kept separate so scoring can be replayed without re-fetching."""

    __tablename__ = "url_features"

    id: Mapped[uuid.UUID] = pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUIDType, ForeignKey("url_scans.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    url_length: Mapped[int | None] = mapped_column(SmallInteger)
    host_length: Mapped[int | None] = mapped_column(SmallInteger)
    path_depth: Mapped[int | None] = mapped_column(SmallInteger)
    query_param_count: Mapped[int | None] = mapped_column(SmallInteger)
    subdomain_count: Mapped[int | None] = mapped_column(SmallInteger)
    digit_ratio: Mapped[float | None] = mapped_column(Numeric(5, 4))
    entropy: Mapped[float | None] = mapped_column(Numeric(6, 4))
    hyphen_count: Mapped[int | None] = mapped_column(SmallInteger)
    has_ip_literal: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_punycode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    homograph_suspected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_at_symbol: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspicious_keywords: Mapped[list] = mapped_column(StrArrayType, default=list, nullable=False)
    suspicious_tld: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    brand_similarity: Mapped[float | None] = mapped_column(Numeric(4, 3))
    brand_target: Mapped[str | None] = mapped_column(String(128))
    domain_age_days: Mapped[int | None] = mapped_column(Integer)
    whois_registrar: Mapped[str | None] = mapped_column(String(255))
    whois_privacy: Mapped[bool | None] = mapped_column(Boolean)
    dns_a_count: Mapped[int | None] = mapped_column(SmallInteger)
    dns_mx_present: Mapped[bool | None] = mapped_column(Boolean)
    dns_ttl: Mapped[int | None] = mapped_column(Integer)
    tls_valid: Mapped[bool | None] = mapped_column(Boolean)
    tls_issuer: Mapped[str | None] = mapped_column(String(255))
    tls_age_days: Mapped[int | None] = mapped_column(Integer)
    tls_expires_in_days: Mapped[int | None] = mapped_column(Integer)
    tls_self_signed: Mapped[bool | None] = mapped_column(Boolean)
    asn: Mapped[int | None] = mapped_column(Integer)
    asn_org: Mapped[str | None] = mapped_column(String(255))
    hosting_country: Mapped[str | None] = mapped_column(String(2))
    is_known_anonymiser: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    content_has_password_field: Mapped[bool | None] = mapped_column(Boolean)
    content_form_external_post: Mapped[bool | None] = mapped_column(Boolean)
    reputation: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    redirect_chain: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    raw_features: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    extracted_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    scan: Mapped[UrlScan] = relationship(back_populates="features")

    __table_args__ = (Index("idx_features_domain_age", "domain_age_days"),)


class SecuritySignal(Base):
    """The scoring ledger. Every AI explanation cites rows from this table."""

    __tablename__ = "security_signals"

    id: Mapped[uuid.UUID] = pk()
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("url_scans.id", ondelete="CASCADE")
    )
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE")
    )
    kind: Mapped[SignalKind] = mapped_column(enum_col(SignalKind, "signal_kind"), nullable=False)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(255), nullable=False)
    triggered: Mapped[bool] = mapped_column(Boolean, nullable=False)
    strength: Mapped[float] = mapped_column(Numeric(5, 4), default=0, nullable=False)
    observed_value: Mapped[str | None] = mapped_column(Text)
    threshold_value: Mapped[str | None] = mapped_column(Text)
    weight: Mapped[float] = mapped_column(Numeric(6, 3), nullable=False)
    contribution: Mapped[float] = mapped_column(Numeric(6, 3), nullable=False)
    data_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    scoring_version: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    scan: Mapped[UrlScan | None] = relationship(back_populates="signals")

    __table_args__ = (
        Index("idx_signals_scan", "scan_id"),
        Index("idx_signals_device", "device_id"),
        Index("idx_signals_code", "code"),
    )


class ThreatDetection(Base):
    __tablename__ = "threat_detections"

    id: Mapped[uuid.UUID] = pk()
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("url_scans.id", ondelete="CASCADE")
    )
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="SET NULL")
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="SET NULL")
    )
    category: Mapped[ThreatCategory] = mapped_column(
        enum_col(ThreatCategory, "threat_category"), nullable=False
    )
    severity: Mapped[Severity] = mapped_column(enum_col(Severity, "severity"), nullable=False)
    confidence: Mapped[float] = mapped_column(Numeric(4, 3), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    signal_codes: Mapped[list] = mapped_column(StrArrayType, default=list, nullable=False)
    detector: Mapped[str] = mapped_column(String(64), nullable=False)
    is_suppressed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suppression_reason: Mapped[str | None] = mapped_column(Text)
    detected_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    scan: Mapped[UrlScan | None] = relationship(back_populates="detections")

    __table_args__ = (
        Index("idx_detections_time", "detected_at"),
        Index("idx_detections_severity", "severity", "detected_at"),
        Index("idx_detections_scan", "scan_id"),
        Index("idx_detections_device", "device_id", "detected_at"),
    )
