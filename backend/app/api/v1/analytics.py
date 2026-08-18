"""Analytics aggregates and bounded CSV export."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy import desc, func, select

from app.core.deps import DB, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import ValidationFailed
from app.db.enums import IncidentStatus
from app.db.models import Anomaly, Device, Incident, SecuritySignal, ThreatDetection, UrlScan
from app.services import audit

router = APIRouter(prefix="/analytics", tags=["analytics"])

EXPORT_LIMIT = 5000


def _since(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


@router.get("/scans")
async def scan_analytics(_: RequireViewer, db: DB, days: int = Query(default=30, ge=1, le=365)):
    since = _since(days)
    rows = (await db.execute(
        select(func.date(UrlScan.created_at), UrlScan.risk_band, func.count())
        .where(UrlScan.created_at >= since)
        .group_by(func.date(UrlScan.created_at), UrlScan.risk_band)
    )).all()
    series: dict[str, dict] = {}
    for day, band, count in rows:
        key = str(day)
        series.setdefault(key, {"date": key, "total": 0})
        series[key][band.value if hasattr(band, "value") else str(band)] = int(count)
        series[key]["total"] += int(count)
    avg = await db.scalar(
        select(func.avg(UrlScan.risk_score)).where(UrlScan.created_at >= since)
    )
    return {"days": days, "series": [series[k] for k in sorted(series)],
            "average_score": round(float(avg), 1) if avg is not None else None}


@router.get("/threats")
async def threat_analytics(_: RequireViewer, db: DB, days: int = Query(default=30, ge=1, le=365)):
    since = _since(days)
    by_category = (await db.execute(
        select(ThreatDetection.category, func.count())
        .where(ThreatDetection.detected_at >= since, ThreatDetection.is_suppressed.is_(False))
        .group_by(ThreatDetection.category).order_by(desc(func.count()))
    )).all()
    return {"days": days,
            "by_category": [{"category": c.value if hasattr(c, "value") else str(c), "count": int(n)}
                            for c, n in by_category]}


@router.get("/devices")
async def device_analytics(_: RequireViewer, db: DB, days: int = Query(default=30, ge=1, le=365)):
    since = _since(days)
    new_by_day = (await db.execute(
        select(func.date(Device.first_seen_at), func.count())
        .where(Device.first_seen_at >= since).group_by(func.date(Device.first_seen_at))
    )).all()
    by_band = (await db.execute(
        select(Device.risk_band, func.count()).group_by(Device.risk_band)
    )).all()
    return {
        "days": days,
        "new_devices": [{"date": str(d), "count": int(n)} for d, n in sorted(new_by_day)],
        "risk_distribution": [{"band": b.value if hasattr(b, "value") else str(b), "count": int(n)}
                              for b, n in by_band],
    }


@router.get("/incidents")
async def incident_analytics(_: RequireViewer, db: DB, days: int = Query(default=30, ge=1, le=365)):
    since = _since(days)
    created = (await db.execute(
        select(func.date(Incident.created_at), func.count())
        .where(Incident.created_at >= since).group_by(func.date(Incident.created_at))
    )).all()
    resolved = (await db.execute(
        select(func.date(Incident.resolved_at), func.count())
        .where(Incident.resolved_at >= since).group_by(func.date(Incident.resolved_at))
    )).all()
    closed = (await db.scalars(
        select(Incident).where(Incident.resolved_at.is_not(None),
                               Incident.created_at >= since)
    )).all()
    mttr = (sum((i.resolved_at - i.created_at).total_seconds() for i in closed) / len(closed) / 60
            if closed else None)
    false_positives = sum(1 for i in closed if i.status is IncidentStatus.FALSE_POSITIVE)
    return {
        "days": days,
        "created": [{"date": str(d), "count": int(n)} for d, n in sorted(created)],
        "resolved": [{"date": str(d), "count": int(n)} for d, n in sorted(resolved)],
        "mttr_minutes": round(mttr, 1) if mttr else None,
        "false_positive_rate": round(false_positives / len(closed), 3) if closed else None,
    }


@router.get("/signals/top")
async def top_signals(_: RequireViewer, db: DB, days: int = Query(default=30, ge=1, le=365),
                      limit: int = Query(default=20, ge=1, le=100)):
    """The tuning input: signals that fire on everything, or never."""
    since = _since(days)
    fired = dict((await db.execute(
        select(SecuritySignal.code, func.count())
        .where(SecuritySignal.created_at >= since, SecuritySignal.triggered.is_(True))
        .group_by(SecuritySignal.code)
    )).all())
    evaluated = dict((await db.execute(
        select(SecuritySignal.code, func.count())
        .where(SecuritySignal.created_at >= since).group_by(SecuritySignal.code)
    )).all())
    rows = [
        {"code": code, "fired": int(fired.get(code, 0)), "evaluated": int(total),
         "fire_rate": round(int(fired.get(code, 0)) / int(total), 3) if total else 0.0}
        for code, total in evaluated.items()
    ]
    rows.sort(key=lambda r: r["fired"], reverse=True)
    return {"days": days, "signals": rows[:limit],
            "note": "A fire rate near 1.0 suggests the threshold is too broad; near 0.0 suggests "
                    "it is unreachable."}


@router.get("/export")
async def export(request: Request, user: RequireAnalyst, db: DB,
                 dataset: str = Query(...), days: int = Query(default=30, ge=1, le=365)):
    since = _since(days)
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    if dataset == "scans":
        writer.writerow(["id", "created_at", "domain", "score", "band", "confidence", "coverage"])
        for s in (await db.scalars(
            select(UrlScan).where(UrlScan.created_at >= since).limit(EXPORT_LIMIT)
        )).all():
            writer.writerow([s.id, s.created_at.isoformat(), s.domain, s.risk_score,
                             s.risk_band.value, float(s.confidence), float(s.evidence_coverage)])
    elif dataset == "incidents":
        writer.writerow(["reference", "created_at", "severity", "status", "rule", "events"])
        for i in (await db.scalars(
            select(Incident).where(Incident.created_at >= since).limit(EXPORT_LIMIT)
        )).all():
            writer.writerow([i.reference, i.created_at.isoformat(), i.severity.value,
                             i.status.value, i.correlation_rule, i.event_count])
    elif dataset == "anomalies":
        writer.writerow(["id", "detected_at", "kind", "severity", "sigma", "baseline_samples"])
        for a in (await db.scalars(
            select(Anomaly).where(Anomaly.detected_at >= since).limit(EXPORT_LIMIT)
        )).all():
            writer.writerow([a.id, a.detected_at.isoformat(), a.kind.value, a.severity.value,
                             float(a.deviation_sigma) if a.deviation_sigma else "",
                             a.baseline_samples])
    else:
        raise ValidationFailed("dataset must be one of: scans, incidents, anomalies")

    await audit.record(
        db, action="analytics.export", actor_id=user.id, actor_label=user.email,
        ip_address=client_ip(request), details={"dataset": dataset, "days": days},
    )
    await db.commit()
    return Response(
        content=buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{dataset}-{days}d.csv"'},
    )
