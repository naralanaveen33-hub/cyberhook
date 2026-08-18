"""Traffic analytics."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query
from sqlalchemy import desc, func, select

from app.core.deps import DB, RequireViewer
from app.db.models import Device, NetworkEvent, TrafficStatistic

router = APIRouter(prefix="/traffic", tags=["traffic"])


def _since(hours: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


@router.get("/overview")
async def overview(_: RequireViewer, db: DB, hours: int = Query(default=24, ge=1, le=720)):
    since = _since(hours)
    rows = (await db.execute(
        select(TrafficStatistic.bucket_start,
               func.sum(TrafficStatistic.bytes_sent),
               func.sum(TrafficStatistic.bytes_received),
               func.sum(TrafficStatistic.connection_count))
        .where(TrafficStatistic.bucket_start >= since)
        .group_by(TrafficStatistic.bucket_start).order_by(TrafficStatistic.bucket_start)
    )).all()
    return {
        "window_hours": hours,
        "series": [{"bucket_start": r[0].isoformat(), "bytes_sent": int(r[1] or 0),
                    "bytes_received": int(r[2] or 0), "connections": int(r[3] or 0)} for r in rows],
        "totals": {
            "bytes_sent": sum(int(r[1] or 0) for r in rows),
            "bytes_received": sum(int(r[2] or 0) for r in rows),
            "connections": sum(int(r[3] or 0) for r in rows),
        },
    }


@router.get("/by-device")
async def by_device(_: RequireViewer, db: DB, hours: int = Query(default=24, ge=1, le=720),
                    limit: int = Query(default=10, ge=1, le=100)):
    rows = (await db.execute(
        select(TrafficStatistic.device_id,
               func.sum(TrafficStatistic.bytes_sent).label("sent"),
               func.sum(TrafficStatistic.bytes_received))
        .where(TrafficStatistic.bucket_start >= _since(hours))
        .group_by(TrafficStatistic.device_id).order_by(desc("sent")).limit(limit)
    )).all()
    devices = {d.id: d for d in (await db.scalars(select(Device))).all()}
    return [{"device_id": str(r[0]), "label": devices[r[0]].display_name if r[0] in devices else "unknown",
             "bytes_sent": int(r[1] or 0), "bytes_received": int(r[2] or 0)} for r in rows]


@router.get("/by-protocol")
async def by_protocol(_: RequireViewer, db: DB, hours: int = Query(default=24, ge=1, le=720)):
    rows = (await db.execute(
        select(NetworkEvent.protocol, func.count(),
               func.coalesce(func.sum(NetworkEvent.bytes_sent), 0))
        .where(NetworkEvent.occurred_at >= _since(hours), NetworkEvent.protocol.is_not(None))
        .group_by(NetworkEvent.protocol).order_by(desc(func.count()))
    )).all()
    return [{"protocol": r[0], "events": int(r[1]), "bytes": int(r[2])} for r in rows]


@router.get("/destinations")
async def destinations(_: RequireViewer, db: DB, hours: int = Query(default=24, ge=1, le=720),
                       limit: int = Query(default=25, ge=1, le=200)):
    since = _since(hours)
    rows = (await db.execute(
        select(NetworkEvent.dst_ip, func.count(),
               func.coalesce(func.sum(NetworkEvent.bytes_sent), 0).label("bytes"),
               func.min(NetworkEvent.occurred_at))
        .where(NetworkEvent.occurred_at >= since, NetworkEvent.dst_ip.is_not(None))
        .group_by(NetworkEvent.dst_ip).order_by(desc("bytes")).limit(limit)
    )).all()
    known_before = set((await db.scalars(
        select(NetworkEvent.dst_ip).where(NetworkEvent.occurred_at < since).distinct()
    )).all())
    return [{"dst_ip": str(r[0]), "connections": int(r[1]), "bytes": int(r[2]),
             "first_seen_in_window": r[3].isoformat(), "rare": r[0] not in known_before}
            for r in rows]


@router.get("/baseline/{device_id}")
async def baseline(device_id: uuid.UUID, _: RequireViewer, db: DB):
    since = _since(24 * 7)
    row = (await db.execute(
        select(func.count(), func.avg(TrafficStatistic.bytes_sent),
               func.max(TrafficStatistic.bytes_sent), func.min(TrafficStatistic.bytes_sent))
        .where(TrafficStatistic.device_id == device_id, TrafficStatistic.bucket_start >= since)
    )).one()
    samples = int(row[0] or 0)
    return {
        "device_id": str(device_id),
        "samples": samples,
        "sufficient": samples >= 20,
        "note": None if samples >= 20 else
        f"Baseline is based on only {samples} samples; anomaly findings for this device "
        "are reported with reduced confidence and may not be reliable.",
        "bytes_sent_mean": float(row[1]) if row[1] is not None else None,
        "bytes_sent_max": int(row[2]) if row[2] is not None else None,
        "bytes_sent_min": int(row[3]) if row[3] is not None else None,
    }
