"""Wires the event bus to persistence, alerting, correlation and WebSocket fan-out.

Registered once at startup. Producers never know who is listening.
"""
from __future__ import annotations

import logging
import uuid

from app.db.enums import Severity
from app.events import Event, EventType, bus

log = logging.getLogger(__name__)

_SEVERITY_FOR_BAND = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                      "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW, "UNKNOWN": Severity.INFO}


async def _fanout_to_websocket(event: Event) -> None:
    if event.channel is None:
        return
    from app.ws.manager import manager

    await manager.broadcast(event.channel, event.type.value, event.payload,
                            correlation_id=event.correlation_id)


async def _alert_on_threat(event: Event) -> None:
    from app.db.session import SessionLocal
    from app.services.alerts import raise_alert

    payload = event.payload
    severity = Severity(payload.get("severity", "MEDIUM"))
    async with SessionLocal() as db:
        await raise_alert(
            db,
            severity=severity,
            title=payload.get("title") or "Threat detected",
            message=f"{payload.get('category', 'Threat')} on {payload.get('domain', 'a scanned URL')} "
                    f"(possible; confidence {payload.get('confidence')}).",
            source_type="threat_detection",
            source_id=_uuid(payload.get("detection_id")),
            dedup_key=f"threat:{payload.get('domain')}:{payload.get('category')}",
        )
        await db.commit()


async def _alert_on_anomaly(event: Event) -> None:
    from app.db.session import SessionLocal
    from app.services.alerts import raise_alert

    payload = event.payload
    async with SessionLocal() as db:
        await raise_alert(
            db,
            severity=Severity(payload.get("severity", "MEDIUM")),
            title=f"{payload.get('kind', 'Anomaly')} on {payload.get('device_label', 'a device')}",
            message=payload.get("description") or "An anomaly was detected.",
            source_type="anomaly",
            source_id=_uuid(payload.get("anomaly_id")),
            device_id=_uuid(payload.get("device_id")),
            dedup_key=f"anomaly:{payload.get('device_id')}:{payload.get('kind')}",
        )
        await db.commit()


async def _alert_on_incident(event: Event) -> None:
    from app.db.session import SessionLocal
    from app.db.models import Incident
    from app.services.alerts import raise_alert
    from app.services.incidents.manager import generate_recommendations

    payload = event.payload
    async with SessionLocal() as db:
        incident_id = _uuid(payload.get("incident_id"))
        await raise_alert(
            db,
            severity=Severity(payload.get("severity", "HIGH")),
            title=f"{payload.get('reference')}: {payload.get('title')}",
            message=f"{payload.get('event_count')} potentially related events "
                    f"(rule {payload.get('correlation_rule')}).",
            source_type="incident",
            source_id=incident_id,
            incident_id=incident_id,
            device_id=_uuid(payload.get("device_id")),
            dedup_key=f"incident:{payload.get('reference')}",
        )
        if incident_id and (incident := await db.get(Incident, incident_id)):
            await generate_recommendations(db, incident)
        await db.commit()


async def _correlate(event: Event) -> None:
    """Correlation runs on the events that can start or extend a chain."""
    from app.db.session import SessionLocal
    from app.services.correlation.engine import evaluate

    async with SessionLocal() as db:
        try:
            await evaluate(db)
            await db.commit()
        except Exception:
            log.exception("correlation pass failed")
            await db.rollback()


def _uuid(value) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value)) if value else None
    except (ValueError, TypeError):
        return None


def register_all() -> None:
    bus.subscribe(None, _fanout_to_websocket)
    bus.subscribe(EventType.THREAT_DETECTED, _alert_on_threat)
    bus.subscribe(EventType.TRAFFIC_ANOMALY, _alert_on_anomaly)
    bus.subscribe(EventType.INCIDENT_CREATED, _alert_on_incident)
    for trigger in (EventType.THREAT_DETECTED, EventType.TRAFFIC_ANOMALY,
                    EventType.DEVICE_DISCOVERED, EventType.URL_SCANNED):
        bus.subscribe(trigger, _correlate)
    log.info("event subscribers registered")
