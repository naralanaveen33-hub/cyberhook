"""Network map and monitor status."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query
from sqlalchemy import desc, func, select

from app.core.config import settings
from app.core.deps import DB, RequireViewer
from app.db.enums import RiskBand
from app.db.models import Anomaly, Device, DeviceObservation, NetworkEvent

router = APIRouter(prefix="/network", tags=["network"])


@router.get("/map")
async def network_map(_: RequireViewer, db: DB, minutes: int = Query(default=60, ge=5, le=1440)):
    since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    devices = (await db.scalars(select(Device))).all()
    anomalous = set((await db.scalars(
        select(Anomaly.device_id).where(Anomaly.detected_at >= since)
    )).all())

    edges = (await db.execute(
        select(NetworkEvent.device_id, NetworkEvent.dst_ip,
               func.coalesce(func.sum(NetworkEvent.bytes_sent), 0).label("bytes"),
               func.count().label("connections"))
        .where(NetworkEvent.occurred_at >= since, NetworkEvent.device_id.is_not(None))
        .group_by(NetworkEvent.device_id, NetworkEvent.dst_ip)
        .order_by(desc("bytes")).limit(200)
    )).all()

    nodes = [{"id": "gateway", "kind": "gateway", "label": "network gateway"}]
    now = datetime.now(timezone.utc)
    for d in devices:
        nodes.append({
            "id": str(d.id), "kind": "device", "label": d.display_name,
            "vendor": d.vendor, "ip": str(d.last_ip) if d.last_ip else None,
            "risk_band": d.risk_band.value, "risk_score": d.risk_score,
            "status": d.status.value, "is_authorized": d.is_authorized,
            "is_new": (now - d.first_seen_at) < timedelta(hours=24),
            "anomalous": d.id in anomalous,
        })
    external = {}
    for device_id, dst_ip, byte_count, connections in edges:
        dst = str(dst_ip) if dst_ip else "gateway"
        if dst != "gateway" and dst not in external:
            external[dst] = {"id": dst, "kind": "external", "label": dst}
    nodes += list(external.values())

    return {
        "nodes": nodes,
        "edges": [
            {"source": str(device_id), "target": str(dst_ip) if dst_ip else "gateway",
             "bytes": int(byte_count), "connections": int(connections),
             "anomalous": device_id in anomalous}
            for device_id, dst_ip, byte_count, connections in edges
        ],
        "generated_at": now.isoformat(),
        "window_minutes": minutes,
    }


@router.get("/status")
async def network_status(_: RequireViewer, db: DB):
    last_batch = await db.scalar(select(func.max(DeviceObservation.observed_at)))
    now = datetime.now(timezone.utc)
    stale = (
        last_batch is None
        or (now - last_batch).total_seconds() > settings.monitor_heartbeat_stale_seconds
    )
    devices = await db.scalar(select(func.count()).select_from(Device)) or 0
    return {
        "status": "no_data" if last_batch is None else ("stale" if stale else "healthy"),
        "authorized_cidrs": settings.authorized_cidrs,
        "authorization_note": (
            "CyberSentinel observes only the networks listed above, and only passively. "
            "No payloads are captured."
        ),
        "last_batch_at": last_batch.isoformat() if last_batch else None,
        "stale_after_seconds": settings.monitor_heartbeat_stale_seconds,
        "devices_known": devices,
    }


@router.get("/flows")
async def flows(_: RequireViewer, db: DB, minutes: int = Query(default=15, ge=1, le=1440),
                limit: int = Query(default=50, ge=1, le=200)):
    since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    rows = (await db.execute(
        select(NetworkEvent.device_id, NetworkEvent.dst_ip, NetworkEvent.dst_port,
               NetworkEvent.protocol,
               func.coalesce(func.sum(NetworkEvent.bytes_sent), 0).label("bytes"),
               func.count().label("connections"))
        .where(NetworkEvent.occurred_at >= since)
        .group_by(NetworkEvent.device_id, NetworkEvent.dst_ip, NetworkEvent.dst_port,
                  NetworkEvent.protocol)
        .order_by(desc("bytes")).limit(limit)
    )).all()
    return [{"device_id": str(r[0]) if r[0] else None, "dst_ip": str(r[1]) if r[1] else None,
             "dst_port": r[2], "protocol": r[3], "bytes": int(r[4]), "connections": int(r[5])}
            for r in rows]
