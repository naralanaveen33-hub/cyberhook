"""Threat detection feed."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select

from app.core.deps import DB, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import NotFound
from app.db.enums import Severity, ThreatCategory
from app.db.models import SecuritySignal, ThreatDetection, UrlScan
from app.schemas.scan import DetectionOut
from app.services import audit

router = APIRouter(prefix="/threats", tags=["threats"])


class SuppressRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


@router.get("", response_model=list[DetectionOut])
async def list_threats(
    _: RequireViewer, db: DB,
    category: ThreatCategory | None = None,
    severity: Severity | None = None,
    include_suppressed: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
):
    stmt = select(ThreatDetection).order_by(desc(ThreatDetection.detected_at)).limit(limit)
    if category:
        stmt = stmt.where(ThreatDetection.category == category)
    if severity:
        stmt = stmt.where(ThreatDetection.severity == severity)
    if not include_suppressed:
        stmt = stmt.where(ThreatDetection.is_suppressed.is_(False))
    return [DetectionOut.model_validate(r) for r in (await db.scalars(stmt)).all()]


@router.get("/summary")
async def summary(_: RequireViewer, db: DB, days: int = Query(default=7, ge=1, le=90)):
    since = datetime.now(timezone.utc) - timedelta(days=days)
    by_category = dict((await db.execute(
        select(ThreatDetection.category, func.count())
        .where(ThreatDetection.detected_at >= since, ThreatDetection.is_suppressed.is_(False))
        .group_by(ThreatDetection.category)
    )).all())
    by_severity = dict((await db.execute(
        select(ThreatDetection.severity, func.count())
        .where(ThreatDetection.detected_at >= since, ThreatDetection.is_suppressed.is_(False))
        .group_by(ThreatDetection.severity)
    )).all())
    suppressed = await db.scalar(
        select(func.count()).select_from(ThreatDetection)
        .where(ThreatDetection.detected_at >= since, ThreatDetection.is_suppressed.is_(True))
    ) or 0
    return {
        "window_days": days,
        "by_category": {k.value if hasattr(k, "value") else str(k): v for k, v in by_category.items()},
        "by_severity": {k.value if hasattr(k, "value") else str(k): v for k, v in by_severity.items()},
        "suppressed": suppressed,
    }


@router.get("/{detection_id}")
async def get_threat(detection_id: uuid.UUID, _: RequireViewer, db: DB):
    detection = await db.get(ThreatDetection, detection_id)
    if detection is None:
        raise NotFound(f"No detection with id {detection_id}")
    signals = []
    if detection.scan_id:
        signals = (await db.scalars(
            select(SecuritySignal).where(
                SecuritySignal.scan_id == detection.scan_id,
                SecuritySignal.code.in_(list(detection.signal_codes or [])),
            )
        )).all()
    scan = await db.get(UrlScan, detection.scan_id) if detection.scan_id else None
    return {
        "detection": DetectionOut.model_validate(detection).model_dump(),
        "justifying_signals": [
            {"id": str(s.id), "code": s.code, "label": s.label,
             "observed_value": s.observed_value, "threshold_value": s.threshold_value,
             "contribution": float(s.contribution)} for s in signals
        ],
        "scan": None if scan is None else {
            "id": str(scan.id), "url": scan.url, "domain": scan.domain,
            "risk_score": scan.risk_score, "risk_band": scan.risk_band.value,
        },
    }


@router.post("/{detection_id}/suppress")
async def suppress(detection_id: uuid.UUID, body: SuppressRequest, request: Request,
                   user: RequireAnalyst, db: DB):
    detection = await db.get(ThreatDetection, detection_id)
    if detection is None:
        raise NotFound(f"No detection with id {detection_id}")
    detection.is_suppressed = True
    detection.suppression_reason = body.reason
    await audit.record(
        db, action="threat.suppress", actor_id=user.id, actor_label=user.email,
        target_type="threat_detection", target_id=detection.id, ip_address=client_ip(request),
        details={"reason": body.reason, "category": detection.category.value},
    )
    await db.commit()
    return {"ok": True, "id": str(detection.id), "is_suppressed": True}
