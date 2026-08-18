"""Unified chronological stream across every event source."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query
from sqlalchemy import desc, or_, select

from app.core.deps import DB, RequireViewer
from app.db.models import (
    Alert, Anomaly, Device, Incident, IncidentEvent, NetworkEvent, ThreatDetection, UrlScan,
)

router = APIRouter(prefix="/timeline", tags=["timeline"])

_TYPES = {"url_scan", "anomaly", "threat_detection", "incident", "alert", "network_event"}


@router.get("")
async def timeline(
    _: RequireViewer, db: DB,
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = None,
    types: str | None = Query(default=None, description="comma-separated event types"),
    device_id: uuid.UUID | None = None,
    incident_id: uuid.UUID | None = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    start = from_ or datetime.now(timezone.utc) - timedelta(hours=24)
    end = to or datetime.now(timezone.utc)
    wanted = {t.strip() for t in types.split(",")} & _TYPES if types else _TYPES

    if incident_id:
        return await _incident_chain(db, incident_id)

    items: list[dict] = []

    if "url_scan" in wanted:
        for s in (await db.scalars(
            select(UrlScan).where(UrlScan.created_at.between(start, end))
            .order_by(desc(UrlScan.created_at)).limit(limit)
        )).all():
            items.append({"type": "url_scan", "id": str(s.id), "at": s.created_at,
                          "title": f"Scanned {s.domain}",
                          "detail": f"{s.risk_band.value}, score {s.risk_score}",
                          "severity": s.risk_band.value})

    if "anomaly" in wanted:
        stmt = select(Anomaly).where(Anomaly.detected_at.between(start, end))
        if device_id:
            stmt = stmt.where(Anomaly.device_id == device_id)
        for a in (await db.scalars(stmt.order_by(desc(Anomaly.detected_at)).limit(limit))).all():
            items.append({"type": "anomaly", "id": str(a.id), "at": a.detected_at,
                          "title": a.kind.value, "detail": a.description,
                          "severity": a.severity.value,
                          "device_id": str(a.device_id) if a.device_id else None})

    if "threat_detection" in wanted:
        for d in (await db.scalars(
            select(ThreatDetection).where(ThreatDetection.detected_at.between(start, end),
                                          ThreatDetection.is_suppressed.is_(False))
            .order_by(desc(ThreatDetection.detected_at)).limit(limit)
        )).all():
            items.append({"type": "threat_detection", "id": str(d.id), "at": d.detected_at,
                          "title": d.title, "detail": d.category.value,
                          "severity": d.severity.value})

    if "incident" in wanted:
        for i in (await db.scalars(
            select(Incident).where(Incident.created_at.between(start, end))
            .order_by(desc(Incident.created_at)).limit(limit)
        )).all():
            items.append({"type": "incident", "id": str(i.id), "at": i.created_at,
                          "title": f"{i.reference}: {i.title}",
                          "detail": f"{i.event_count} potentially related events",
                          "severity": i.severity.value})

    if "alert" in wanted:
        for a in (await db.scalars(
            select(Alert).where(Alert.created_at.between(start, end))
            .order_by(desc(Alert.created_at)).limit(limit)
        )).all():
            items.append({"type": "alert", "id": str(a.id), "at": a.created_at,
                          "title": a.title, "detail": a.message, "severity": a.severity.value})

    if "network_event" in wanted:
        stmt = select(NetworkEvent).where(NetworkEvent.occurred_at.between(start, end))
        if device_id:
            stmt = stmt.where(NetworkEvent.device_id == device_id)
        for e in (await db.scalars(
            stmt.order_by(desc(NetworkEvent.occurred_at)).limit(min(limit, 100))
        )).all():
            items.append({"type": "network_event", "id": str(e.event_uuid), "at": e.occurred_at,
                          "title": e.event_type.value,
                          "detail": f"{e.dst_ip}:{e.dst_port}" if e.dst_ip else "",
                          "severity": "INFO",
                          "device_id": str(e.device_id) if e.device_id else None})

    items.sort(key=lambda x: x["at"], reverse=True)
    for item in items:
        item["at"] = item["at"].isoformat()
    return {"window": {"from": start.isoformat(), "to": end.isoformat()},
            "items": items[:limit], "total": len(items)}


@router.get("/correlation/{correlation_id}")
async def by_correlation(correlation_id: uuid.UUID, _: RequireViewer, db: DB):
    """Everything sharing one correlation id — the chain view."""
    events = (await db.scalars(
        select(NetworkEvent).where(NetworkEvent.correlation_id == correlation_id)
        .order_by(NetworkEvent.occurred_at)
    )).all()
    return {
        "correlation_id": str(correlation_id),
        "items": [{"type": "network_event", "id": str(e.event_uuid),
                   "at": e.occurred_at.isoformat(), "title": e.event_type.value,
                   "detail": f"{e.dst_ip}:{e.dst_port}" if e.dst_ip else ""} for e in events],
    }


async def _incident_chain(db, incident_id: uuid.UUID) -> dict:
    from app.services.correlation.engine import CAUSALITY_DISCLAIMER

    rows = (await db.scalars(
        select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)
        .order_by(IncidentEvent.sequence_no)
    )).all()
    return {
        "incident_id": str(incident_id),
        "disclaimer": CAUSALITY_DISCLAIMER,
        "items": [{"type": e.source_type, "id": str(e.source_id),
                   "at": e.occurred_at.isoformat(), "sequence_no": e.sequence_no,
                   "relation": e.relation, "relation_basis": e.relation_basis,
                   "relation_score": float(e.relation_score), "detail": e.note or ""}
                  for e in rows],
    }
