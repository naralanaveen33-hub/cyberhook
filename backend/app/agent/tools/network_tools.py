"""network_monitor, device_analyzer, anomaly_detector.

Read-only over stored observations. These tools do not run detection and cannot
touch a network interface.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc, func, select

from app.agent.tools.base import envelope, failure, ref, tool
from app.core.config import settings
from app.db.enums import RiskBand, Severity
from app.db.models import Anomaly, Device, DeviceObservation, Incident, SecuritySignal, TrafficStatistic

_WINDOWS = {"1h": 1, "6h": 6, "24h": 24, "7d": 168, "30d": 720}


def _since(window: str) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=_WINDOWS.get(window, 24))


@tool("network_monitor",
      "Return aggregate state of the authorized monitored network for a time window: "
      "device counts, traffic totals, top talkers and monitor health.",
      {"type": "object",
       "properties": {"window": {"type": "string", "enum": list(_WINDOWS)},
                      "device_id": {"type": ["string", "null"]}},
       "required": ["window"]})
async def network_monitor(db, window: str = "24h", device_id: str | None = None) -> dict:
    since = _since(window)
    total = await db.scalar(select(func.count()).select_from(Device)) or 0
    active = await db.scalar(
        select(func.count()).select_from(Device).where(Device.last_seen_at >= since)
    ) or 0
    new = await db.scalar(
        select(func.count()).select_from(Device).where(Device.first_seen_at >= since)
    ) or 0

    stmt = select(
        func.coalesce(func.sum(TrafficStatistic.bytes_sent), 0),
        func.coalesce(func.sum(TrafficStatistic.bytes_received), 0),
    ).where(TrafficStatistic.bucket_start >= since)
    if device_id:
        try:
            stmt = stmt.where(TrafficStatistic.device_id == uuid.UUID(device_id))
        except ValueError:
            return failure("network_monitor", "BAD_ARG", f"device_id {device_id} is not a UUID")
    sent, received = (await db.execute(stmt)).one()

    talkers = (await db.execute(
        select(TrafficStatistic.device_id, func.sum(TrafficStatistic.bytes_sent).label("b"))
        .where(TrafficStatistic.bucket_start >= since)
        .group_by(TrafficStatistic.device_id).order_by(desc("b")).limit(5)
    )).all()

    last_batch = await db.scalar(select(func.max(DeviceObservation.observed_at)))
    stale = (
        last_batch is None
        or (datetime.now(timezone.utc) - last_batch).total_seconds() > settings.monitor_heartbeat_stale_seconds
    )

    return envelope(
        "network_monitor",
        {
            "window": {"from": since.isoformat(), "to": datetime.now(timezone.utc).isoformat()},
            "authorized_cidrs": settings.authorized_cidrs,
            "devices": {"total": total, "active": active, "new_in_window": new},
            "traffic": {
                "bytes_sent": int(sent), "bytes_received": int(received),
                "top_talkers": [{"device_id": str(d), "bytes": int(b)} for d, b in talkers],
            },
            "monitor_health": {
                "status": "stale" if stale else "healthy",
                "last_batch_at": last_batch.isoformat() if last_batch else None,
            },
        },
        evidence_refs=[ref("device", d) for d, _ in talkers],
        coverage=0.0 if last_batch is None else 1.0,
        unavailable=[] if last_batch else ["network_monitor.observations"],
    )


@tool("device_analyzer",
      "Return a device profile with its risk block, risk drivers, traffic baseline and "
      "recent anomalies. Null device_type/os_guess means unknown — do not infer them.",
      {"type": "object", "properties": {"device_id": {"type": "string"}}, "required": ["device_id"]})
async def device_analyzer(db, device_id: str) -> dict:
    try:
        device = await db.get(Device, uuid.UUID(device_id))
    except (ValueError, AttributeError):
        return failure("device_analyzer", "BAD_ARG", f"device_id {device_id} is not a UUID")
    if device is None:
        return failure("device_analyzer", "NOT_FOUND", f"No device with id {device_id}")

    drivers = (await db.scalars(
        select(SecuritySignal)
        .where(SecuritySignal.device_id == device.id, SecuritySignal.triggered.is_(True))
        .order_by(desc(SecuritySignal.contribution)).limit(10)
    )).all()
    recent = (await db.scalars(
        select(Anomaly).where(Anomaly.device_id == device.id, Anomaly.detected_at >= _since("24h"))
        .order_by(desc(Anomaly.detected_at)).limit(10)
    )).all()

    stats = (await db.execute(
        select(func.count(), func.avg(TrafficStatistic.bytes_sent))
        .where(TrafficStatistic.device_id == device.id,
               TrafficStatistic.bucket_start >= _since("7d"))
    )).one()
    samples = int(stats[0] or 0)

    refs = [ref("device", device.id)]
    refs += [ref("security_signal", s.id, s.code) for s in drivers]
    refs += [ref("anomaly", a.id, a.kind.value) for a in recent]

    return envelope(
        "device_analyzer",
        {
            "device": {
                "id": str(device.id), "vendor": device.vendor, "hostname": device.hostname,
                "device_type": device.device_type, "os_guess": device.os_guess,
                "status": device.status.value, "is_authorized": device.is_authorized,
                "first_seen_at": device.first_seen_at.isoformat(),
                "last_seen_at": device.last_seen_at.isoformat(),
            },
            "risk": {
                "score": device.risk_score if device.risk_band is not RiskBand.UNKNOWN else None,
                "band": device.risk_band.value,
                "confidence": float(device.risk_confidence),
                "updated_at": device.risk_updated_at.isoformat() if device.risk_updated_at else None,
            },
            "risk_drivers": [
                {"id": str(s.id), "code": s.code, "label": s.label,
                 "contribution": float(s.contribution)} for s in drivers
            ],
            "baseline": {
                "samples": samples,
                "bytes_sent_mean": float(stats[1]) if stats[1] is not None else None,
                "sufficient": samples >= 20,
            },
            "recent_anomalies": [
                {"id": str(a.id), "kind": a.kind.value, "severity": a.severity.value,
                 "deviation_sigma": float(a.deviation_sigma) if a.deviation_sigma is not None else None,
                 "detected_at": a.detected_at.isoformat(), "confidence": float(a.confidence)}
                for a in recent
            ],
        },
        evidence_refs=refs,
        coverage=1.0 if samples >= 20 else 0.5,
        unavailable=[] if samples >= 20 else ["device_analyzer.baseline"],
    )


@tool("anomaly_detector",
      "Return stored anomalies with their baseline context. Does not run detection. "
      "Low baseline_samples means the finding is weakly supported.",
      {"type": "object",
       "properties": {"device_id": {"type": ["string", "null"]},
                      "window": {"type": "string", "enum": list(_WINDOWS)},
                      "min_severity": {"type": "string",
                                       "enum": ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]}},
       "required": ["window"]})
async def anomaly_detector(db, window: str = "24h", device_id: str | None = None,
                           min_severity: str = "LOW") -> dict:
    stmt = select(Anomaly).where(Anomaly.detected_at >= _since(window))
    if device_id:
        try:
            stmt = stmt.where(Anomaly.device_id == uuid.UUID(device_id))
        except ValueError:
            return failure("anomaly_detector", "BAD_ARG", f"device_id {device_id} is not a UUID")

    floor = Severity(min_severity).rank
    rows = [
        a for a in (await db.scalars(stmt.order_by(desc(Anomaly.detected_at)).limit(50))).all()
        if Severity(a.severity).rank >= floor
    ]
    sufficient = all(a.baseline_samples >= 20 for a in rows) if rows else True

    return envelope(
        "anomaly_detector",
        {
            "anomalies": [
                {
                    "id": str(a.id), "device_id": str(a.device_id) if a.device_id else None,
                    "kind": a.kind.value, "severity": a.severity.value, "detector": a.detector,
                    "window_start": a.window_start.isoformat(), "window_end": a.window_end.isoformat(),
                    "observed_value": float(a.observed_value) if a.observed_value is not None else None,
                    "baseline_value": float(a.baseline_value) if a.baseline_value is not None else None,
                    "deviation_sigma": float(a.deviation_sigma) if a.deviation_sigma is not None else None,
                    "baseline_samples": a.baseline_samples, "confidence": float(a.confidence),
                    "description": a.description, "detected_at": a.detected_at.isoformat(),
                }
                for a in rows
            ],
            "count": len(rows),
            "baseline_sufficient": sufficient,
        },
        evidence_refs=[ref("anomaly", a.id, a.kind.value) for a in rows],
        coverage=1.0 if sufficient else 0.5,
        unavailable=[] if sufficient else ["anomaly_detector.baseline"],
    )
