"""Incident lifecycle and recommendation generation."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.enums import IncidentStatus, Severity
from app.db.models import Incident, IncidentEvent, Recommendation
from app.events import Event, EventType, bus

log = logging.getLogger(__name__)

_TERMINAL = {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}

#: Advisory only. Nothing here is ever executed automatically.
RULE_RECOMMENDATIONS: dict[str, list[dict]] = {
    "rule.scan_then_egress": [
        {"priority": Severity.HIGH, "category": "investigation",
         "action": "Confirm whether anyone submitted credentials to the scanned link",
         "rationale": "The scan was assessed as high risk shortly before unusual egress was observed. "
                      "The two are potentially related; confirming user action distinguishes them."},
        {"priority": Severity.HIGH, "category": "containment",
         "action": "Review the destination of the egress traffic and block it if unrecognised",
         "rationale": "The destination had not been observed on this network before."},
        {"priority": Severity.MEDIUM, "category": "user_action",
         "action": "Reset credentials that may have been exposed",
         "rationale": "Precautionary: the page requested credentials on an untrusted domain."},
    ],
    "rule.newdevice_anomaly": [
        {"priority": Severity.HIGH, "category": "investigation",
         "action": "Identify the unrecognised device and confirm whether it is expected",
         "rationale": "The device has not been marked as known by an operator."},
        {"priority": Severity.MEDIUM, "category": "hardening",
         "action": "Mark the device as authorized, or remove its network access",
         "rationale": "Unknown devices carry a standing risk contribution until classified."},
    ],
    "rule.portscan_then_conn": [
        {"priority": Severity.HIGH, "category": "containment",
         "action": "Isolate the device exhibiting enumeration behaviour pending review",
         "rationale": "Port-scan-shaped activity preceded a new outbound connection."},
    ],
    "rule.scan_cluster": [
        {"priority": Severity.MEDIUM, "category": "user_action",
         "action": "Warn users about links referencing this domain",
         "rationale": "Several high-risk links pointing at the same domain were scanned in a short window."},
    ],
}

_DEFAULT_RECS = [
    {"priority": Severity.MEDIUM, "category": "investigation",
     "action": "Review the linked events and confirm whether they warrant action",
     "rationale": "The events were grouped as potentially related by a correlation rule."},
]


async def generate_recommendations(db: AsyncSession, incident: Incident) -> list[Recommendation]:
    existing = await db.scalar(
        select(Recommendation).where(Recommendation.incident_id == incident.id)
    )
    if existing:
        return []

    events = (await db.scalars(
        select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
    )).all()
    refs = [{"type": e.source_type, "id": str(e.source_id)} for e in events]

    out = []
    now = datetime.now(timezone.utc)
    for spec in RULE_RECOMMENDATIONS.get(incident.correlation_rule, _DEFAULT_RECS):
        rec = Recommendation(
            id=uuid.uuid4(),
            incident_id=incident.id,
            device_id=incident.primary_device_id,
            priority=spec["priority"],
            action=spec["action"],
            rationale=spec["rationale"],
            category=spec["category"],
            evidence_refs=refs,
            created_at=now,
        )
        db.add(rec)
        out.append(rec)
    await db.flush()
    return out


async def transition(
    db: AsyncSession,
    incident: Incident,
    *,
    status: IncidentStatus | None = None,
    assigned_to: uuid.UUID | None = None,
    resolution_note: str | None = None,
) -> Incident:
    changes: list[str] = []
    if status and status != incident.status:
        if incident.status in _TERMINAL and status not in _TERMINAL:
            log.info("reopening incident", extra={"reference": incident.reference})
        incident.status = status
        changes.append(f"status -> {status.value}")
        if status in _TERMINAL:
            incident.resolved_at = datetime.now(timezone.utc)
    if assigned_to is not None:
        incident.assigned_to = assigned_to
        changes.append("assigned")
    if resolution_note is not None:
        incident.resolution_note = resolution_note
        changes.append("note updated")

    await db.flush()
    if changes:
        await bus.publish(Event(EventType.INCIDENT_UPDATED, {
            "incident_id": str(incident.id), "reference": incident.reference,
            "status": incident.status.value, "severity": incident.severity.value,
            "change": "; ".join(changes),
        }))
    return incident
