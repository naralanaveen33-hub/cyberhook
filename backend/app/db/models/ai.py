from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import TS, Base, JSONType, TimestampMixin, UUIDType, enum_col, pk
from app.db.enums import AnalysisKind, ReportKind, ReportStatus, Severity


class AIAnalysis(Base):
    """Every LLM output stored with the exact evidence it was given."""

    __tablename__ = "ai_analysis"

    id: Mapped[uuid.UUID] = pk()
    kind: Mapped[AnalysisKind] = mapped_column(enum_col(AnalysisKind, "analysis_kind"), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
    simple_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    technical_details: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    evidence_snapshot: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    tool_calls: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    unavailable: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(32), nullable=False)
    grounding_passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    grounding_notes: Mapped[str | None] = mapped_column(Text)
    is_fallback: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    uncertainty_level: Mapped[str] = mapped_column(String(16), default="moderate", nullable=False)
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    __table_args__ = (
        Index("idx_ai_subject", "subject_type", "subject_id", "created_at"),
        Index("idx_ai_kind", "kind", "created_at"),
    )


class Recommendation(Base):
    __tablename__ = "recommendations"

    id: Mapped[uuid.UUID] = pk()
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("ai_analysis.id", ondelete="CASCADE")
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="CASCADE")
    )
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("devices.id", ondelete="CASCADE")
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("url_scans.id", ondelete="CASCADE")
    )
    priority: Mapped[Severity] = mapped_column(enum_col(Severity, "severity"), nullable=False)
    action: Mapped[str] = mapped_column(String(255), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    is_automatable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_completed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    completed_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
    completed_at: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(TS, nullable=False)

    __table_args__ = (
        Index("idx_recs_incident", "incident_id", "priority"),
        Index("idx_recs_open", "is_completed", "priority"),
    )


class Report(Base, TimestampMixin):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = pk()
    kind: Mapped[ReportKind] = mapped_column(enum_col(ReportKind, "report_kind"), nullable=False)
    status: Mapped[ReportStatus] = mapped_column(
        enum_col(ReportStatus, "report_status"), default=ReportStatus.QUEUED, nullable=False
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("incidents.id", ondelete="CASCADE")
    )
    period_start: Mapped[datetime | None] = mapped_column(TS)
    period_end: Mapped[datetime | None] = mapped_column(TS)
    generated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("users.id", ondelete="SET NULL")
    )
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDType, ForeignKey("ai_analysis.id", ondelete="SET NULL")
    )
    content_md: Mapped[str | None] = mapped_column(Text)
    evidence_refs: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    file_path: Mapped[str | None] = mapped_column(Text)
    file_format: Mapped[str | None] = mapped_column(String(16))
    file_bytes: Mapped[int | None] = mapped_column(BigInteger)
    error_detail: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        Index("idx_reports_kind_time", "kind", "created_at"),
        Index("idx_reports_incident", "incident_id"),
        Index("idx_reports_status", "status"),
    )
