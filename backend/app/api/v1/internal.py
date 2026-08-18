"""Internal API for the network monitor. Service-token authenticated, not user JWT."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.core.config import settings
from app.core.deps import DB, require_service_token
from app.db.enums import AnomalyKind, Severity
from app.db.models import Anomaly, Device
from app.events import Event, EventType, bus
from app.services import audit
from app.services.network import ingest

router = APIRouter(
    prefix="/internal", tags=["internal"], dependencies=[Depends(require_service_token)]
)


class ObservationBatch(BaseModel):
    batch_id: uuid.UUID
    collected_at: datetime
    authorized_cidrs: list[str] = Field(default_factory=list)
    devices: list[dict] = Field(default_factory=list)
    events: list[dict] = Field(default_factory=list)
    traffic: list[dict] = Field(default_factory=list)


class MonitorAnomaly(BaseModel):
    device_mac_hash: str
    kind: AnomalyKind
    severity: Severity
    detector: str
    description: str
    window_start: datetime
    window_end: datetime
    observed_value: float | None = None
    baseline_value: float | None = None
    deviation_sigma: float | None = None
    baseline_samples: int = 0
    evidence: dict = Field(default_factory=dict)


class AnomalyBatch(BaseModel):
    batch_id: uuid.UUID
    authorized_cidrs: list[str] = Field(default_factory=list)
    anomalies: list[MonitorAnomaly] = Field(default_factory=list)


class Heartbeat(BaseModel):
    monitor_id: str
    authorized_cidrs: list[str]
    mode: str = "live"
    dropped_batches: int = 0
    uptime_seconds: float = 0


@router.post("/observations", status_code=status.HTTP_202_ACCEPTED)
async def post_observations(body: ObservationBatch, db: DB):
    result = await ingest.ingest_batch(db, body.model_dump(mode="json"))

    # Detection and risk scoring run over stored history, where the baselines live.
    from app.services.network import detectors, device_risk

    anomalies = 0
    for device_id in result.pop("device_ids", {}).values():
        device = await db.get(Device, uuid.UUID(device_id))
        if device is None:
            continue
        anomalies += len(await detectors.run_for_device(db, device))
        await device_risk.rescore(db, device)

    await db.commit()
    return {**result, "anomalies_detected": anomalies}


@router.post("/anomalies", status_code=status.HTTP_202_ACCEPTED)
async def post_anomalies(body: AnomalyBatch, db: DB):
    """Anomalies only the live monitor can observe (e.g. scan patterns in flight)."""
    ingest.assert_authorized(body.authorized_cidrs)
    created = 0
    now = datetime.now(timezone.utc)
    for item in body.anomalies:
        device = await db.scalar(select(Device).where(Device.mac_hash == item.device_mac_hash))
        if device is None:
            continue
        anomaly = Anomaly(
            id=uuid.uuid4(), device_id=device.id, kind=item.kind, severity=item.severity,
            detected_at=now, window_start=item.window_start, window_end=item.window_end,
            observed_value=item.observed_value, baseline_value=item.baseline_value,
            deviation_sigma=item.deviation_sigma, detector=item.detector,
            baseline_samples=item.baseline_samples,
            confidence=round(min(1.0, item.baseline_samples / 50) if item.baseline_samples else 0.25, 3),
            description=item.description, evidence=item.evidence, created_at=now,
        )
        db.add(anomaly)
        await db.flush()
        created += 1
        await bus.publish(Event(EventType.TRAFFIC_ANOMALY, {
            "anomaly_id": str(anomaly.id), "device_id": str(device.id),
            "device_label": device.display_name, "kind": anomaly.kind.value,
            "severity": anomaly.severity.value, "description": anomaly.description,
            "baseline_samples": anomaly.baseline_samples, "confidence": float(anomaly.confidence),
            "occurred_at": now.isoformat(),
        }, correlation_id=body.batch_id))
    await db.commit()
    return {"accepted": created}


@router.post("/heartbeat")
async def heartbeat(body: Heartbeat, db: DB):
    ingest.assert_authorized(body.authorized_cidrs)
    await bus.publish(Event(EventType.MONITOR_STATUS, {
        "monitor_id": body.monitor_id, "status": "healthy", "mode": body.mode,
        "authorized_cidrs": body.authorized_cidrs, "dropped_batches": body.dropped_batches,
        "uptime_seconds": body.uptime_seconds,
        "received_at": datetime.now(timezone.utc).isoformat(),
    }))
    await audit.record(
        db, action="monitor.heartbeat", actor_label=f"monitor:{body.monitor_id}",
        details={"mode": body.mode, "cidrs": body.authorized_cidrs},
    )
    await db.commit()
    return {"ok": True, "server_cidrs": settings.authorized_cidrs}
