"""Device inventory and detail."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field, IPvAnyAddress
from sqlalchemy import desc, func, select

from app.core.deps import DB, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import NotFound
from app.db.enums import DeviceStatus, RiskBand
from app.db.models import (
    AIAnalysis, Anomaly, Device, DeviceObservation, Incident, IncidentEvent, NetworkEvent,
    SecuritySignal, TrafficStatistic,
)
from app.schemas.common import ORMModel
from app.services import audit

router = APIRouter(prefix="/devices", tags=["devices"])


class DeviceOut(ORMModel):
    id: uuid.UUID
    mac_hash: str
    vendor: str | None
    hostname: str | None
    last_ip: IPvAnyAddress | None
    device_type: str | None
    os_guess: str | None
    status: DeviceStatus
    is_authorized: bool
    risk_score: int
    risk_band: RiskBand
    risk_confidence: float
    first_seen_at: datetime
    last_seen_at: datetime
    notes: str | None


class DeviceUpdate(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=2000)
    is_authorized: bool | None = None
    status: DeviceStatus | None = None
    device_type: str | None = Field(default=None, max_length=64)


async def _get(db, device_id: uuid.UUID) -> Device:
    device = await db.get(Device, device_id)
    if device is None:
        raise NotFound(f"No device with id {device_id}")
    return device


@router.get("", response_model=list[DeviceOut])
async def list_devices(
    _: RequireViewer, db: DB,
    status: DeviceStatus | None = None,
    risk_band: RiskBand | None = None,
    is_new: bool | None = None,
    q: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    stmt = select(Device).order_by(desc(Device.risk_score), desc(Device.last_seen_at)).limit(limit)
    if status:
        stmt = stmt.where(Device.status == status)
    if risk_band:
        stmt = stmt.where(Device.risk_band == risk_band)
    if is_new:
        stmt = stmt.where(Device.first_seen_at >= datetime.now(timezone.utc) - timedelta(hours=24))
    if q:
        pattern = f"%{q.lower()}%"
        stmt = stmt.where(
            func.lower(func.coalesce(Device.hostname, "")).like(pattern)
            | func.lower(func.coalesce(Device.vendor, "")).like(pattern)
        )
    return [DeviceOut.model_validate(d) for d in (await db.scalars(stmt)).all()]


@router.get("/summary")
async def device_summary(_: RequireViewer, db: DB):
    by_status = dict((await db.execute(
        select(Device.status, func.count()).group_by(Device.status)
    )).all())
    by_band = dict((await db.execute(
        select(Device.risk_band, func.count()).group_by(Device.risk_band)
    )).all())
    unauthorized = await db.scalar(
        select(func.count()).select_from(Device).where(Device.is_authorized.is_(False))
    ) or 0
    return {
        "by_status": {k.value if hasattr(k, "value") else str(k): v for k, v in by_status.items()},
        "by_risk_band": {k.value if hasattr(k, "value") else str(k): v for k, v in by_band.items()},
        "unauthorized": unauthorized,
    }


@router.get("/{device_id}", response_model=DeviceOut)
async def get_device(device_id: uuid.UUID, _: RequireViewer, db: DB):
    return DeviceOut.model_validate(await _get(db, device_id))


@router.patch("/{device_id}", response_model=DeviceOut)
async def update_device(device_id: uuid.UUID, body: DeviceUpdate, request: Request,
                        user: RequireAnalyst, db: DB):
    device = await _get(db, device_id)
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(device, key, value)
    await audit.record(
        db, action="device.update", actor_id=user.id, actor_label=user.email,
        target_type="device", target_id=device.id, ip_address=client_ip(request),
        details=changes,
    )
    if "is_authorized" in changes:
        from app.services.network.device_risk import rescore

        await rescore(db, device)
    await db.commit()
    return DeviceOut.model_validate(device)


@router.post("/{device_id}/authorize", response_model=DeviceOut)
async def authorize_device(device_id: uuid.UUID, request: Request, user: RequireAnalyst, db: DB):
    device = await _get(db, device_id)
    device.is_authorized = True
    from app.services.network.device_risk import rescore

    await rescore(db, device)
    await audit.record(
        db, action="device.authorize", actor_id=user.id, actor_label=user.email,
        target_type="device", target_id=device.id, ip_address=client_ip(request),
    )
    await db.commit()
    return DeviceOut.model_validate(device)


@router.get("/{device_id}/observations")
async def observations(device_id: uuid.UUID, _: RequireViewer, db: DB,
                       limit: int = Query(default=100, ge=1, le=500)):
    await _get(db, device_id)
    rows = (await db.scalars(
        select(DeviceObservation).where(DeviceObservation.device_id == device_id)
        .order_by(desc(DeviceObservation.observed_at)).limit(limit)
    )).all()
    return [{"observed_at": o.observed_at.isoformat(), "ip": str(o.ip_address) if o.ip_address else None,
             "source": o.signal_source, "is_new_device": o.is_new_device} for o in rows]


@router.get("/{device_id}/traffic")
async def device_traffic(device_id: uuid.UUID, _: RequireViewer, db: DB,
                         hours: int = Query(default=24, ge=1, le=720)):
    await _get(db, device_id)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = (await db.scalars(
        select(TrafficStatistic).where(TrafficStatistic.device_id == device_id,
                                       TrafficStatistic.bucket_start >= since)
        .order_by(TrafficStatistic.bucket_start)
    )).all()
    return [{"bucket_start": r.bucket_start.isoformat(), "bytes_sent": r.bytes_sent,
             "bytes_received": r.bytes_received, "connection_count": r.connection_count,
             "unique_destinations": r.unique_destinations} for r in rows]


@router.get("/{device_id}/events")
async def device_events(device_id: uuid.UUID, _: RequireViewer, db: DB,
                        limit: int = Query(default=100, ge=1, le=500)):
    await _get(db, device_id)
    rows = (await db.scalars(
        select(NetworkEvent).where(NetworkEvent.device_id == device_id)
        .order_by(desc(NetworkEvent.occurred_at)).limit(limit)
    )).all()
    return [{"id": str(e.event_uuid), "type": e.event_type.value,
             "occurred_at": e.occurred_at.isoformat(),
             "dst_ip": str(e.dst_ip) if e.dst_ip else None, "dst_port": e.dst_port,
             "protocol": e.protocol, "bytes_sent": e.bytes_sent} for e in rows]


@router.get("/{device_id}/anomalies")
async def device_anomalies(device_id: uuid.UUID, _: RequireViewer, db: DB,
                           limit: int = Query(default=50, ge=1, le=200)):
    await _get(db, device_id)
    rows = (await db.scalars(
        select(Anomaly).where(Anomaly.device_id == device_id)
        .order_by(desc(Anomaly.detected_at)).limit(limit)
    )).all()
    return [{"id": str(a.id), "kind": a.kind.value, "severity": a.severity.value,
             "detected_at": a.detected_at.isoformat(), "description": a.description,
             "deviation_sigma": float(a.deviation_sigma) if a.deviation_sigma is not None else None,
             "baseline_samples": a.baseline_samples, "confidence": float(a.confidence),
             "incident_id": str(a.incident_id) if a.incident_id else None} for a in rows]


@router.get("/{device_id}/signals")
async def device_signals(device_id: uuid.UUID, _: RequireViewer, db: DB):
    await _get(db, device_id)
    rows = (await db.scalars(
        select(SecuritySignal).where(SecuritySignal.device_id == device_id)
        .order_by(desc(SecuritySignal.contribution))
    )).all()
    return [{"id": str(s.id), "code": s.code, "label": s.label, "triggered": s.triggered,
             "observed_value": s.observed_value, "threshold_value": s.threshold_value,
             "weight": float(s.weight), "contribution": float(s.contribution),
             "data_available": s.data_available} for s in rows]


@router.get("/{device_id}/incidents")
async def device_incidents(device_id: uuid.UUID, _: RequireViewer, db: DB):
    await _get(db, device_id)
    direct = (await db.scalars(
        select(Incident).where(Incident.primary_device_id == device_id)
        .order_by(desc(Incident.created_at))
    )).all()
    return [{"id": str(i.id), "reference": i.reference, "title": i.title,
             "severity": i.severity.value, "status": i.status.value,
             "created_at": i.created_at.isoformat()} for i in direct]


@router.post("/{device_id}/analysis", status_code=201)
async def analyse_device(device_id: uuid.UUID, user: RequireAnalyst, db: DB):
    await _get(db, device_id)
    from app.agent.runner import analyse

    analysis = await analyse(db, "device", device_id, requested_by=user.id)
    await db.commit()
    return {"analysis_id": str(analysis.id), "grounding_passed": analysis.grounding_passed,
            "simple_explanation": analysis.simple_explanation,
            "technical_details": analysis.technical_details,
            "is_fallback": analysis.is_fallback}
