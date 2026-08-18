"""Overview page aggregates."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query
from sqlalchemy import desc, func, select

from app.core.config import settings
from app.core.deps import DB, RequireViewer
from app.db.enums import AlertStatus, DeviceStatus, IncidentStatus, RiskBand
from app.db.models import (
    Alert, Anomaly, Device, DeviceObservation, Incident, ThreatDetection, UrlScan,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
async def summary(_: RequireViewer, db: DB, hours: int = Query(default=24, ge=1, le=168)):
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)

    bands = dict((await db.execute(
        select(UrlScan.risk_band, func.count()).where(UrlScan.created_at >= since)
        .group_by(UrlScan.risk_band)
    )).all())
    total_scans = sum(bands.values())

    devices_total = await db.scalar(select(func.count()).select_from(Device)) or 0
    devices_active = await db.scalar(
        select(func.count()).select_from(Device).where(Device.status == DeviceStatus.ACTIVE)
    ) or 0
    devices_new = await db.scalar(
        select(func.count()).select_from(Device).where(Device.first_seen_at >= since)
    ) or 0
    devices_high = await db.scalar(
        select(func.count()).select_from(Device)
        .where(Device.risk_band.in_([RiskBand.HIGH, RiskBand.CRITICAL]))
    ) or 0

    inc_counts = dict((await db.execute(
        select(Incident.status, func.count()).group_by(Incident.status)
    )).all())
    critical_open = await db.scalar(
        select(func.count()).select_from(Incident).where(
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]),
            Incident.severity == "CRITICAL",
        )
    ) or 0

    unack = await db.scalar(
        select(func.count()).select_from(Alert).where(Alert.status == AlertStatus.NEW)
    ) or 0
    last_batch = await db.scalar(select(func.max(DeviceObservation.observed_at)))
    stale = (
        last_batch is None
        or (now - last_batch).total_seconds() > settings.monitor_heartbeat_stale_seconds
    )

    return {
        "window": {"from": since.isoformat(), "to": now.isoformat()},
        "scans": {"total": total_scans,
                  "by_band": {b.value if hasattr(b, "value") else str(b): c for b, c in bands.items()}},
        "devices": {"total": devices_total, "active": devices_active,
                    "new_24h": devices_new, "high_risk": devices_high},
        "incidents": {
            "open": int(inc_counts.get(IncidentStatus.OPEN, 0)),
            "investigating": int(inc_counts.get(IncidentStatus.INVESTIGATING, 0)),
            "critical": critical_open,
            "resolved": int(inc_counts.get(IncidentStatus.RESOLVED, 0)),
        },
        "alerts": {"unacknowledged": unack},
        "monitor": {
            "status": "no_data" if last_batch is None else ("stale" if stale else "healthy"),
            "last_batch_at": last_batch.isoformat() if last_batch else None,
            "authorized_cidrs": settings.authorized_cidrs,
        },
    }


@router.get("/activity")
async def activity(_: RequireViewer, db: DB, limit: int = Query(default=20, ge=1, le=100)):
    """Merged recent stream across scans, anomalies and incidents."""
    scans = (await db.scalars(
        select(UrlScan).order_by(desc(UrlScan.created_at)).limit(limit)
    )).all()
    anomalies = (await db.scalars(
        select(Anomaly).order_by(desc(Anomaly.detected_at)).limit(limit)
    )).all()
    incidents = (await db.scalars(
        select(Incident).order_by(desc(Incident.created_at)).limit(limit)
    )).all()

    items = (
        [{"type": "url_scan", "id": str(s.id), "at": s.created_at,
          "title": f"Scanned {s.domain}", "band": s.risk_band.value, "score": s.risk_score}
         for s in scans]
        + [{"type": "anomaly", "id": str(a.id), "at": a.detected_at,
            "title": a.description, "severity": a.severity.value} for a in anomalies]
        + [{"type": "incident", "id": str(i.id), "at": i.created_at,
            "title": f"{i.reference}: {i.title}", "severity": i.severity.value} for i in incidents]
    )
    items.sort(key=lambda x: x["at"], reverse=True)
    for item in items:
        item["at"] = item["at"].isoformat()
    return items[:limit]


@router.get("/risk-trend")
async def risk_trend(_: RequireViewer, db: DB, days: int = Query(default=7, ge=1, le=90)):
    since = datetime.now(timezone.utc) - timedelta(days=days)
    rows = (await db.execute(
        select(func.date(UrlScan.created_at), UrlScan.risk_band, func.count())
        .where(UrlScan.created_at >= since)
        .group_by(func.date(UrlScan.created_at), UrlScan.risk_band)
    )).all()
    trend: dict[str, dict[str, int]] = {}
    for day, band, count in rows:
        key = str(day)
        band_value = band.value if hasattr(band, "value") else str(band)
        trend.setdefault(key, {})[band_value] = int(count)
    return [{"date": d, "bands": b} for d, b in sorted(trend.items())]
