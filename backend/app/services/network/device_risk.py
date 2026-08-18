"""Device risk scoring: assemble facts, run the same deterministic engine, persist ledger."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.enums import IncidentStatus, RiskBand, Severity
from app.db.models import Anomaly, Device, Incident, NetworkEvent, SecuritySignal, TrafficStatistic
from app.events import Event, EventType, bus
from app.services.scoring.catalog import SCORING_VERSION
from app.services.scoring.device_catalog import DEVICE_SIGNALS, DEVICE_THRESHOLDS, DeviceFacts
from app.services.scoring.engine import score as run_scoring

log = logging.getLogger(__name__)

#: Only publish when the picture actually changed, so the dashboard stays quiet.
SCORE_DELTA_NOTIFY = 10


async def gather_facts(db: AsyncSession, device: Device) -> DeviceFacts:
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)
    week_ago = now - timedelta(days=7)

    samples = await db.scalar(
        select(func.count()).select_from(TrafficStatistic).where(
            TrafficStatistic.device_id == device.id, TrafficStatistic.bucket_start >= week_ago
        )
    ) or 0

    sev_counts = dict((await db.execute(
        select(Anomaly.severity, func.count())
        .where(Anomaly.device_id == device.id, Anomaly.detected_at >= day_ago)
        .group_by(Anomaly.severity)
    )).all())

    portscan = await db.scalar(
        select(func.count()).select_from(Anomaly).where(
            Anomaly.device_id == device.id, Anomaly.detected_at >= day_ago,
            Anomaly.detector == "detector.portscan",
        )
    ) or 0

    rare = await db.scalar(
        select(Anomaly).where(
            Anomaly.device_id == device.id, Anomaly.detected_at >= day_ago,
            Anomaly.detector == "detector.raredest",
        ).order_by(Anomaly.detected_at.desc())
    )
    off_hours = await db.scalar(
        select(Anomaly).where(
            Anomaly.device_id == device.id, Anomaly.detected_at >= day_ago,
            Anomaly.detector == "detector.offhours",
        ).order_by(Anomaly.detected_at.desc())
    )
    protocol = await db.scalar(
        select(func.count()).select_from(Anomaly).where(
            Anomaly.device_id == device.id, Anomaly.detected_at >= day_ago,
            Anomaly.detector == "detector.protocol",
        )
    ) or 0

    open_incidents = await db.scalar(
        select(func.count()).select_from(Incident).where(
            Incident.primary_device_id == device.id,
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]),
        )
    ) or 0

    return DeviceFacts(
        is_authorized=device.is_authorized,
        first_seen_hours=(now - device.first_seen_at).total_seconds() / 3600,
        hostname_known=bool(device.hostname),
        baseline_samples=int(samples),
        high_anomalies_24h=int(sev_counts.get(Severity.HIGH, 0)) + int(sev_counts.get(Severity.CRITICAL, 0)),
        medium_anomalies_24h=int(sev_counts.get(Severity.MEDIUM, 0)),
        portscan_24h=bool(portscan),
        rare_destination_ratio=float(rare.observed_value) if rare and rare.observed_value is not None else None,
        off_hours_ratio=float(off_hours.observed_value) if off_hours and off_hours.observed_value is not None else None,
        protocol_deviation=bool(protocol),
        open_incidents=int(open_incidents),
    )


async def rescore(db: AsyncSession, device: Device) -> Device:
    facts = await gather_facts(db, device)
    result = run_scoring(facts, signals=DEVICE_SIGNALS, thresholds=DEVICE_THRESHOLDS,
                         version=SCORING_VERSION)

    old_score, old_band = device.risk_score, device.risk_band
    device.risk_score = result.score
    device.risk_band = result.band
    device.risk_confidence = result.confidence
    device.risk_updated_at = datetime.now(timezone.utc)

    # The ledger is replaced wholesale: a device's current risk always has exactly
    # one explanation, not an append-only pile of stale rows.
    await db.execute(delete(SecuritySignal).where(SecuritySignal.device_id == device.id))
    now = datetime.now(timezone.utc)
    for s in result.signals:
        db.add(SecuritySignal(
            id=uuid.uuid4(), device_id=device.id, kind=s.kind, code=s.code, label=s.label,
            triggered=s.triggered, strength=s.strength, observed_value=s.observed_value,
            threshold_value=s.threshold_value, weight=s.weight, contribution=s.contribution,
            data_available=s.data_available, source=s.source,
            scoring_version=result.scoring_version, created_at=now,
        ))
    await db.flush()

    if old_band != result.band or abs((old_score or 0) - result.score) >= SCORE_DELTA_NOTIFY:
        await bus.publish(Event(EventType.DEVICE_RISK_CHANGED, {
            "device_id": str(device.id), "label": device.display_name,
            "old_score": old_score, "new_score": result.score,
            "old_band": old_band.value if old_band else None, "new_band": result.band.value,
            "confidence": result.confidence,
            "drivers": [
                {"code": s.code, "label": s.label, "contribution": round(s.contribution, 2)}
                for s in result.triggered[:5]
            ],
        }))
    return device


async def rescore_all(db: AsyncSession, since_hours: int = 24) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
    devices = (await db.scalars(select(Device).where(Device.last_seen_at >= cutoff))).all()
    for device in devices:
        await rescore(db, device)
    return len(devices)
