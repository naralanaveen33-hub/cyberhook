"""Anomaly detectors over stored traffic buckets.

They live server-side because that is where the history is. Every detector states
its baseline sample count, and confidence scales with it — a spike over four
samples is reported as a spike over four samples.
"""
from __future__ import annotations

import logging
import statistics
import uuid
from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone

from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.enums import AnomalyKind, Severity
from app.db.models import Anomaly, Device, NetworkEvent, TrafficStatistic
from app.events import Event, EventType, bus

log = logging.getLogger(__name__)

MIN_SAMPLES = 20
BASELINE_DAYS = 7
Z_THRESHOLD = 3.0
Z_HIGH = 5.0
#: A spike over a very tight baseline can compute to thousands of sigma. That is
#: arithmetically true and rhetorically useless, so the reported figure is capped
#: and phrased as a floor. The raw ratio stays in `evidence` for anyone who wants it.
Z_REPORT_CAP = 50.0
PORTSCAN_PORTS = 15
PORTSCAN_DESTS = 10
BURST_MAD_MULT = 5.0
OFF_HOURS = (time(22, 0), time(6, 0))
RARE_DEST_MIN_BYTES = 1_000_000


@dataclass(slots=True)
class Finding:
    kind: AnomalyKind
    severity: Severity
    detector: str
    description: str
    observed: float | None = None
    baseline: float | None = None
    sigma: float | None = None
    threshold: float | None = None
    samples: int = 0
    evidence: dict | None = None

    @property
    def confidence(self) -> float:
        return round(min(1.0, self.samples / 50) if self.samples else 0.25, 3)


def _confidence_severity(sigma: float | None) -> Severity:
    if sigma is None:
        return Severity.MEDIUM
    if abs(sigma) >= Z_HIGH:
        return Severity.HIGH
    return Severity.MEDIUM


async def run_for_device(db: AsyncSession, device: Device, window_minutes: int = 15) -> list[Anomaly]:
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=window_minutes)
    baseline_start = now - timedelta(days=BASELINE_DAYS)

    recent = (await db.scalars(
        select(TrafficStatistic)
        .where(TrafficStatistic.device_id == device.id,
               TrafficStatistic.bucket_start >= window_start)
    )).all()
    baseline = (await db.scalars(
        select(TrafficStatistic)
        .where(TrafficStatistic.device_id == device.id,
               TrafficStatistic.bucket_start >= baseline_start,
               TrafficStatistic.bucket_start < window_start)
    )).all()

    findings: list[Finding] = []
    findings += _volume(recent, baseline)
    findings += _burst(recent, baseline)
    findings += _off_hours(recent, baseline)
    findings += await _portscan(db, device, window_start)
    findings += await _rare_destination(db, device, window_start)
    findings += await _protocol_deviation(db, device, window_start, baseline_start)
    if device.first_seen_at >= now - timedelta(hours=24):
        findings.append(Finding(
            AnomalyKind.NEW_DEVICE, Severity.MEDIUM, "detector.newdevice",
            "Device first appeared on the network within the last 24 hours",
            samples=0,
        ))

    return await _persist(db, device, findings, window_start, now, window_minutes)


def _volume(recent, baseline) -> list[Finding]:
    if len(baseline) < MIN_SAMPLES or not recent:
        return []
    values = [float(b.bytes_sent) for b in baseline]
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values)
    if stdev == 0:
        return []
    observed = max(float(r.bytes_sent) for r in recent)
    z = (observed - mean) / stdev
    if z < Z_THRESHOLD:
        return []
    capped = min(z, Z_REPORT_CAP)
    prefix = "over " if z > Z_REPORT_CAP else ""
    return [Finding(
        AnomalyKind.VOLUME_SPIKE, _confidence_severity(z), "detector.volume.zscore",
        f"Egress volume {prefix}{capped:.1f} sigma above the {BASELINE_DAYS}-day baseline "
        f"(observed {int(observed):,} bytes vs mean {int(mean):,})",
        observed=observed, baseline=mean, sigma=round(capped, 3), threshold=Z_THRESHOLD,
        samples=len(baseline),
        evidence={"raw_sigma": round(z, 3), "reported_sigma_capped_at": Z_REPORT_CAP,
                  "stdev": round(stdev, 2)},
    )]


def _burst(recent, baseline) -> list[Finding]:
    if len(baseline) < MIN_SAMPLES or not recent:
        return []
    counts = [float(b.connection_count) for b in baseline]
    median = statistics.median(counts)
    mad = statistics.median([abs(c - median) for c in counts]) or 1.0
    observed = max(float(r.connection_count) for r in recent)
    if observed <= median + BURST_MAD_MULT * mad:
        return []
    return [Finding(
        AnomalyKind.CONNECTION_BURST, Severity.MEDIUM, "detector.connburst",
        f"Connection count {observed:.0f} exceeds {BURST_MAD_MULT:.0f}x MAD above median {median:.0f}",
        observed=observed, baseline=median, threshold=median + BURST_MAD_MULT * mad,
        samples=len(baseline),
    )]


def _off_hours(recent, baseline) -> list[Finding]:
    if len(baseline) < MIN_SAMPLES or not recent:
        return []
    total = sum(float(b.bytes_sent) + float(b.bytes_received) for b in baseline) or 1.0
    off = sum(
        float(b.bytes_sent) + float(b.bytes_received)
        for b in baseline
        if b.bucket_start.time() >= OFF_HOURS[0] or b.bucket_start.time() < OFF_HOURS[1]
    )
    ratio = off / total
    if ratio <= 0.10:
        return []
    return [Finding(
        AnomalyKind.OFF_HOURS_ACTIVITY, Severity.LOW, "detector.offhours",
        f"{ratio:.0%} of traffic falls outside the configured active window",
        observed=round(ratio, 4), baseline=0.10, threshold=0.10, samples=len(baseline),
    )]


async def _portscan(db, device, window_start) -> list[Finding]:
    ports, dests = (await db.execute(
        select(func.count(distinct(NetworkEvent.dst_port)), func.count(distinct(NetworkEvent.dst_ip)))
        .where(NetworkEvent.device_id == device.id, NetworkEvent.occurred_at >= window_start)
    )).one()
    if (ports or 0) < PORTSCAN_PORTS or (dests or 0) < PORTSCAN_DESTS:
        return []
    return [Finding(
        AnomalyKind.PORT_SCAN_PATTERN, Severity.HIGH, "detector.portscan",
        f"Contacted {ports} distinct ports across {dests} destinations in the window",
        observed=float(ports), threshold=float(PORTSCAN_PORTS), samples=0,
        evidence={"distinct_ports": ports, "distinct_destinations": dests},
    )]


async def _rare_destination(db, device, window_start) -> list[Finding]:
    """A destination unseen network-wide before this window."""
    recent_dests = (await db.scalars(
        select(distinct(NetworkEvent.dst_ip)).where(
            NetworkEvent.device_id == device.id,
            NetworkEvent.occurred_at >= window_start,
            NetworkEvent.dst_ip.is_not(None),
        )
    )).all()
    if not recent_dests:
        return []
    seen_before = set((await db.scalars(
        select(distinct(NetworkEvent.dst_ip)).where(
            NetworkEvent.occurred_at < window_start,
            NetworkEvent.dst_ip.in_(recent_dests),
        )
    )).all())
    rare = [d for d in recent_dests if d not in seen_before]
    if not rare:
        return []
    volume = await db.scalar(
        select(func.coalesce(func.sum(NetworkEvent.bytes_sent), 0)).where(
            NetworkEvent.device_id == device.id,
            NetworkEvent.occurred_at >= window_start,
            NetworkEvent.dst_ip.in_(rare),
        )
    ) or 0
    if int(volume) < RARE_DEST_MIN_BYTES:
        return []
    ratio = len(rare) / len(recent_dests)
    return [Finding(
        AnomalyKind.RARE_DESTINATION, Severity.MEDIUM, "detector.raredest",
        f"{len(rare)} destination(s) not previously observed network-wide, "
        f"carrying {int(volume):,} bytes",
        observed=round(ratio, 4), threshold=0.10, samples=0,
        evidence={"rare_destinations": [str(d) for d in rare[:10]], "bytes": int(volume)},
    )]


async def _protocol_deviation(db, device, window_start, baseline_start) -> list[Finding]:
    recent = set((await db.scalars(
        select(distinct(NetworkEvent.protocol)).where(
            NetworkEvent.device_id == device.id,
            NetworkEvent.occurred_at >= window_start,
            NetworkEvent.protocol.is_not(None),
        )
    )).all())
    if not recent:
        return []
    historic = set((await db.scalars(
        select(distinct(NetworkEvent.protocol)).where(
            NetworkEvent.device_id == device.id,
            NetworkEvent.occurred_at >= baseline_start,
            NetworkEvent.occurred_at < window_start,
            NetworkEvent.protocol.is_not(None),
        )
    )).all())
    if not historic:
        return []  # no history means no deviation can be claimed
    novel = recent - historic
    if not novel:
        return []
    return [Finding(
        AnomalyKind.PROTOCOL_DEVIATION, Severity.LOW, "detector.protocol",
        f"Protocol(s) {', '.join(sorted(novel))} not present in this device's 7-day history",
        samples=len(historic), evidence={"novel_protocols": sorted(novel)},
    )]


async def _persist(db, device, findings: list[Finding], window_start, now,
                   window_minutes: int) -> list[Anomaly]:
    created: list[Anomaly] = []
    for f in findings:
        # One row per finding, not a stream of near-duplicates. Matching on exact
        # window_start is too strict: the monitor delivers at-least-once, so a retried
        # batch arrives with a slightly shifted window and the same detector would fire
        # again. Suppress any repeat of the same detector on the same device inside the
        # detector's own window instead.
        exists = await db.scalar(
            select(Anomaly).where(
                Anomaly.device_id == device.id,
                Anomaly.detector == f.detector,
                Anomaly.detected_at >= now - timedelta(minutes=window_minutes),
            )
        )
        if exists:
            continue
        anomaly = Anomaly(
            id=uuid.uuid4(), device_id=device.id, kind=f.kind, severity=f.severity,
            detected_at=now, window_start=window_start, window_end=now,
            observed_value=f.observed, baseline_value=f.baseline, deviation_sigma=f.sigma,
            threshold_used=f.threshold, detector=f.detector, baseline_samples=f.samples,
            confidence=f.confidence, description=f.description, evidence=f.evidence or {},
            created_at=now,
        )
        db.add(anomaly)
        created.append(anomaly)

    if created:
        await db.flush()
    for a in created:
        await bus.publish(Event(EventType.TRAFFIC_ANOMALY, {
            "anomaly_id": str(a.id), "device_id": str(device.id), "device_label": device.display_name,
            "kind": a.kind.value, "severity": a.severity.value,
            "observed": float(a.observed_value) if a.observed_value is not None else None,
            "baseline": float(a.baseline_value) if a.baseline_value is not None else None,
            "deviation_sigma": float(a.deviation_sigma) if a.deviation_sigma is not None else None,
            "baseline_samples": a.baseline_samples, "confidence": float(a.confidence),
            "description": a.description, "occurred_at": a.detected_at.isoformat(),
        }))
    return created


async def run_all(db: AsyncSession, window_minutes: int = 15) -> int:
    since = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    devices = (await db.scalars(select(Device).where(Device.last_seen_at >= since))).all()
    total = 0
    for device in devices:
        total += len(await run_for_device(db, device, window_minutes))
    return total
