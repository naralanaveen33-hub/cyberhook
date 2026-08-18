"""The correlation engine.

Groups events that are *potentially related*. It does not infer causation,
attribute intent, or identify actors. Every link carries the basis on which it
was made so a human can judge the grouping rather than trust it.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.enums import AnomalyKind, IncidentStatus, RiskBand, Severity
from app.db.models import (
    Anomaly, Device, DeviceObservation, Incident, IncidentEvent, NetworkEvent, UrlScan,
)
from app.events import Event, EventType, bus
from app.services.correlation.rules import (
    LINK_THRESHOLD, RULES, Rule, relation_score, temporal_score,
)

log = logging.getLogger(__name__)

_BAND_RANK = {b.value: i for i, b in enumerate(
    [RiskBand.UNKNOWN, RiskBand.LOW, RiskBand.MEDIUM, RiskBand.HIGH, RiskBand.CRITICAL]
)}

CAUSALITY_DISCLAIMER = (
    "Events are grouped as potentially related. Correlation does not establish causation."
)

#: Correlation is triggered by every relevant event, so several passes can overlap.
#: Each runs in its own session, so two passes would both see "no such link yet" and
#: both insert. Serialising the pass is simpler and cheaper than reconciling after.
#: The lock is created lazily against the running loop — a module-level Lock binds to
#: whichever loop imported it, which breaks under per-test event loops.
_locks: dict[int, asyncio.Lock] = {}


def _pass_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    key = id(loop)
    lock = _locks.get(key)
    if lock is None:
        lock = _locks[key] = asyncio.Lock()
        if len(_locks) > 8:  # loops are long-lived; this only grows in tests
            for stale in list(_locks)[:-4]:
                if stale != key:
                    _locks.pop(stale, None)
    return lock


class Candidate:
    """One event, normalised into the shape the matcher works with."""

    __slots__ = ("source_type", "source_id", "occurred_at", "device_id", "destination", "meta")

    def __init__(self, source_type: str, source_id: uuid.UUID, occurred_at: datetime,
                 device_id: uuid.UUID | None = None, destination: str | None = None,
                 meta: dict | None = None):
        self.source_type = source_type
        self.source_id = source_id
        self.occurred_at = occurred_at
        self.device_id = device_id
        self.destination = destination
        self.meta = meta or {}


async def _collect(db: AsyncSession, since: datetime) -> list[Candidate]:
    out: list[Candidate] = []

    for scan in (await db.scalars(
        select(UrlScan).where(UrlScan.created_at >= since,
                              UrlScan.risk_band.in_([RiskBand.HIGH, RiskBand.CRITICAL]))
    )).all():
        out.append(Candidate("url_scan", scan.id, scan.created_at,
                             destination=scan.registered_domain,
                             meta={"band": scan.risk_band.value, "score": scan.risk_score,
                                   "domain": scan.domain}))

    for anomaly in (await db.scalars(
        select(Anomaly).where(Anomaly.detected_at >= since)
    )).all():
        dest = None
        if anomaly.kind is AnomalyKind.RARE_DESTINATION:
            dests = (anomaly.evidence or {}).get("rare_destinations") or []
            dest = dests[0] if dests else None
        out.append(Candidate("anomaly", anomaly.id, anomaly.detected_at,
                             device_id=anomaly.device_id, destination=dest,
                             meta={"kind": anomaly.kind.value, "severity": anomaly.severity.value,
                                   "confidence": float(anomaly.confidence),
                                   "samples": anomaly.baseline_samples,
                                   "description": anomaly.description}))

    for obs in (await db.scalars(
        select(DeviceObservation).where(DeviceObservation.observed_at >= since,
                                        DeviceObservation.is_new_device.is_(True))
    )).all():
        out.append(Candidate("device_observation", uuid.UUID(int=obs.id) if isinstance(obs.id, int)
                             else obs.id, obs.observed_at, device_id=obs.device_id,
                             meta={"new_device": True, "row_id": obs.id}))

    for ev in (await db.scalars(
        select(NetworkEvent).where(NetworkEvent.occurred_at >= since).limit(500)
    )).all():
        out.append(Candidate("network_event", ev.event_uuid, ev.occurred_at,
                             device_id=ev.device_id,
                             destination=str(ev.dst_ip) if ev.dst_ip else None,
                             meta={"type": ev.event_type.value, "port": ev.dst_port}))

    return sorted(out, key=lambda c: c.occurred_at)


def _passes_filter(rule: Rule, c: Candidate) -> bool:
    f = rule.trigger_filter
    if c.source_type == "url_scan" and (band := f.get("scan_min_band")):
        if _BAND_RANK.get(c.meta.get("band", "UNKNOWN"), 0) < _BAND_RANK[band]:
            return False
    if c.source_type == "anomaly":
        if kinds := f.get("anomaly_kinds"):
            if c.meta.get("kind") not in kinds:
                return False
        if min_sev := f.get("anomaly_min_severity"):
            if Severity(c.meta.get("severity", "INFO")).rank < Severity(min_sev).rank:
                return False
    return True


def _entity_basis(rule: Rule, a: Candidate, b: Candidate) -> str | None:
    """Returns the strongest basis that actually holds, or None if none does."""
    if a.device_id and b.device_id and a.device_id == b.device_id:
        return "same_device"
    if a.destination and b.destination and a.destination == b.destination:
        return "same_destination"
    if rule.entity_basis == "same_subnet":
        # Every candidate here came from the same authorized network by construction.
        return "same_subnet"
    return None


def _match(rule: Rule, candidates: list[Candidate]) -> list[list[tuple[Candidate, str, float]]]:
    """Returns groups of (candidate, basis, relation_score)."""
    window = timedelta(minutes=rule.window_minutes)
    first_kind, second_kind = rule.sequence[0], rule.sequence[-1]
    groups: list[list[tuple[Candidate, str, float]]] = []
    used: set[tuple[str, uuid.UUID]] = set()

    heads = [c for c in candidates if c.source_type == first_kind and _passes_filter(rule, c)]
    for head in heads:
        if (head.source_type, head.source_id) in used:
            continue
        partners = []
        for other in candidates:
            if other is head or other.source_type != second_kind:
                continue
            if not _passes_filter(rule, other):
                continue
            delta = (other.occurred_at - head.occurred_at).total_seconds()
            if delta < 0 or delta > window.total_seconds():
                continue
            basis = _entity_basis(rule, head, other)
            if basis is None:
                continue
            sc = relation_score(temporal_score(delta), basis, pattern_matched=True)
            if sc < LINK_THRESHOLD:
                continue
            partners.append((other, basis, sc))

        if len(partners) + 1 < max(rule.min_count, 2):
            continue
        group = [(head, "trigger", 1.0), *partners]
        groups.append(group)
        used |= {(c.source_type, c.source_id) for c, _, _ in group}
    return groups


async def _next_reference(db: AsyncSession) -> str:
    year = datetime.now(timezone.utc).year
    count = await db.scalar(select(func.count()).select_from(Incident)) or 0
    return f"INC-{year}-{count + 1:04d}"


def _incident_severity(rule: Rule, group) -> Severity:
    worst = rule.severity
    for c, _, _ in group:
        if c.source_type == "anomaly":
            sev = Severity(c.meta.get("severity", "INFO"))
            if sev.rank > worst.rank:
                worst = sev
        if c.source_type == "url_scan" and c.meta.get("band") == "CRITICAL":
            worst = Severity.CRITICAL if worst.rank < Severity.CRITICAL.rank else worst
    return worst


def _incident_confidence(group) -> float:
    """Weak links produce a visibly weak incident."""
    link_scores = [s for _, basis, s in group if basis != "trigger"] or [0.5]
    evidence_conf = [
        c.meta.get("confidence", 0.7) for c, _, _ in group if c.source_type == "anomaly"
    ] or [0.7]
    mean_link = sum(link_scores) / len(link_scores)
    mean_evidence = sum(evidence_conf) / len(evidence_conf)
    return round(mean_link * mean_evidence, 3)


def _correlation_key(rule: Rule, group) -> str:
    head = group[0][0]
    entity = str(head.device_id or head.destination or head.source_id)
    bucket = head.occurred_at.strftime("%Y-%m-%dT%H")
    return f"{rule.id}|{entity}|{bucket}"


async def evaluate(db: AsyncSession, lookback_minutes: int = 360) -> list[Incident]:
    async with _pass_lock():
        since = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
        candidates = await _collect(db, since)
        if not candidates:
            return []

        created: list[Incident] = []
        for rule in RULES:
            for group in _match(rule, candidates):
                incident = await _upsert_incident(db, rule, group)
                if incident is not None:
                    created.append(incident)
        return created


async def _upsert_incident(db: AsyncSession, rule: Rule, group) -> Incident | None:
    key = _correlation_key(rule, group)
    existing = await db.scalar(
        select(Incident).where(
            Incident.correlation_key == key,
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]),
        )
    )
    times = [c.occurred_at for c, _, _ in group]
    severity = _incident_severity(rule, group)
    device_id = next((c.device_id for c, _, _ in group if c.device_id), None)

    if existing:
        added = await _attach_events(db, existing, group)
        if not added:
            return None
        existing.last_event_at = max(existing.last_event_at, max(times))
        existing.event_count += added
        if severity.rank > Severity(existing.severity).rank:
            existing.severity = severity
        existing.confidence = _incident_confidence(group)
        await db.flush()
        await bus.publish(Event(EventType.INCIDENT_UPDATED, {
            "incident_id": str(existing.id), "reference": existing.reference,
            "status": existing.status.value, "severity": existing.severity.value,
            "event_count": existing.event_count, "change": f"{added} event(s) attached",
        }))
        return existing

    incident = Incident(
        id=uuid.uuid4(),
        reference=await _next_reference(db),
        title=rule.title,
        severity=severity,
        risk_score=_incident_score(rule, group, severity),
        confidence=_incident_confidence(group),
        correlation_rule=rule.id,
        correlation_key=key,
        summary=f"{rule.rationale} {CAUSALITY_DISCLAIMER}",
        primary_device_id=device_id,
        event_count=0,
        first_event_at=min(times),
        last_event_at=max(times),
    )
    db.add(incident)
    await db.flush()
    incident.event_count = await _attach_events(db, incident, group)
    await db.flush()

    await bus.publish(Event(EventType.INCIDENT_CREATED, {
        "incident_id": str(incident.id), "reference": incident.reference,
        "title": incident.title, "severity": incident.severity.value,
        "risk_score": incident.risk_score, "confidence": float(incident.confidence),
        "correlation_rule": rule.id, "event_count": incident.event_count,
        "device_id": str(device_id) if device_id else None,
        "related_event_ids": [str(c.source_id) for c, _, _ in group],
        "disclaimer": CAUSALITY_DISCLAIMER,
        "occurred_at": incident.first_event_at.isoformat(),
    }))
    log.info("incident created", extra={"reference": incident.reference, "rule": rule.id})
    return incident


def _incident_score(rule: Rule, group, severity: Severity) -> int:
    """Incidents rank against each other on the same 0-100 scale as everything else."""
    base = {Severity.INFO: 5, Severity.LOW: 20, Severity.MEDIUM: 45,
            Severity.HIGH: 65, Severity.CRITICAL: 85}[severity]
    breadth = min(10, (len(group) - 1) * 3)
    devices = len({c.device_id for c, _, _ in group if c.device_id})
    return min(100, base + breadth + (5 if devices > 1 else 0))


async def _attach_events(db: AsyncSession, incident: Incident, group) -> int:
    existing = {
        (e.source_type, str(e.source_id))
        for e in (await db.scalars(
            select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
        )).all()
    }
    seq = await db.scalar(
        select(func.coalesce(func.max(IncidentEvent.sequence_no), 0))
        .where(IncidentEvent.incident_id == incident.id)
    ) or 0

    added = 0
    now = datetime.now(timezone.utc)
    for candidate, basis, sc in sorted(group, key=lambda g: g[0].occurred_at):
        key = (candidate.source_type, str(candidate.source_id))
        if key in existing:
            continue
        seq += 1
        db.add(IncidentEvent(
            id=uuid.uuid4(),
            incident_id=incident.id,
            source_type=candidate.source_type,
            source_id=candidate.source_id,
            occurred_at=candidate.occurred_at,
            sequence_no=seq,
            relation="potentially_related",
            relation_basis=("temporal" if basis == "trigger" else basis),
            relation_score=sc,
            note=candidate.meta.get("description") or candidate.meta.get("domain"),
            created_at=now,
        ))
        existing.add(key)
        added += 1

    # Back-link the contributing rows so the reverse lookup works from either side.
    for candidate, _, _ in group:
        if candidate.source_type == "anomaly":
            anomaly = await db.get(Anomaly, candidate.source_id)
            if anomaly is not None and anomaly.incident_id is None:
                anomaly.incident_id = incident.id
    return added
