from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.db.enums import GatewayAction, RiskBand, ScanStatus, Severity, ThreatCategory
from app.schemas.common import ORMModel, RiskBlock


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    context: str | None = Field(default=None, max_length=64)


class SignalOut(ORMModel):
    id: uuid.UUID
    code: str
    kind: str
    label: str
    triggered: bool
    observed_value: str | None
    threshold_value: str | None
    weight: float
    contribution: float
    data_available: bool
    source: str


class DetectionOut(ORMModel):
    id: uuid.UUID
    category: ThreatCategory
    severity: Severity
    confidence: float
    title: str
    summary: str
    signal_codes: list[str]
    detector: str
    is_suppressed: bool
    detected_at: datetime
    scan_id: uuid.UUID | None = None
    device_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


class ScanSummary(ORMModel):
    id: uuid.UUID
    url: str
    domain: str
    registered_domain: str | None
    status: ScanStatus
    risk_score: int | None
    risk_band: RiskBand
    confidence: float
    gateway_action: GatewayAction
    created_at: datetime


class ScanResult(BaseModel):
    scan_id: uuid.UUID
    status: ScanStatus
    url: str
    normalised_url: str
    final_url: str | None
    domain: str
    registered_domain: str | None
    risk: RiskBlock
    categories: list[dict]
    top_signals: list[dict]
    unavailable: list[str]
    redirect_count: int
    http_status: int | None
    duration_ms: int | None
    error_code: str | None = None
    error_detail: str | None = None
    ai_analysis_id: uuid.UUID | None = None
    ai_status: str = "pending"
    gateway_token: str | None = None
    created_at: datetime


class ScanDetail(ScanResult):
    signals: list[SignalOut] = []
    detections: list[DetectionOut] = []
    features: dict | None = None
    redirect_chain: list[dict] = []


class RedirectChainOut(BaseModel):
    hops: list[dict]
    redirect_count: int
    limit: int
    truncated: bool
    cross_domain_hops: int


class GatewayDecision(BaseModel):
    scan_id: uuid.UUID
    action: GatewayAction
    token: str = Field(min_length=8, max_length=128)
    #: Optional client provenance (e.g. "extension"), surfaced in the audit log only.
    source: str | None = Field(default=None, max_length=32)
    device_label: str | None = Field(default=None, max_length=64)


class ValidateResponse(BaseModel):
    ok: bool
    normalised_url: str | None = None
    host: str | None = None
    scheme: str | None = None
    warnings: list[str] = []
    reason: str | None = None
