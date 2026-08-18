"""Alert generation and delivery bookkeeping."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.enums import AlertStatus, Severity
from app.db.models import Alert
from app.events import Event, EventType, bus

log = logging.getLogger(__name__)

#: Only these reach a human. Everything quieter stays in the feeds.
NOTIFY_FLOOR = Severity.MEDIUM


async def raise_alert(
    db: AsyncSession,
    *,
    severity: Severity,
    title: str,
    message: str,
    source_type: str,
    source_id: uuid.UUID | None = None,
    incident_id: uuid.UUID | None = None,
    device_id: uuid.UUID | None = None,
    dedup_key: str | None = None,
) -> Alert | None:
    if Severity(severity).rank < NOTIFY_FLOOR.rank:
        return None

    if dedup_key:
        existing = await db.scalar(
            select(Alert).where(Alert.dedup_key == dedup_key, Alert.status == AlertStatus.NEW)
        )
        if existing:
            return None  # already surfaced and still unacknowledged

    alert = Alert(
        id=uuid.uuid4(),
        severity=severity,
        title=title[:255],
        message=message,
        source_type=source_type,
        source_id=source_id,
        incident_id=incident_id,
        device_id=device_id,
        dedup_key=dedup_key,
        delivered_at=datetime.now(timezone.utc),
    )
    db.add(alert)
    await db.flush()

    await bus.publish(Event(EventType.ALERT_RAISED, {
        "alert_id": str(alert.id), "severity": alert.severity.value, "title": alert.title,
        "message": alert.message, "source_type": source_type,
        "source_id": str(source_id) if source_id else None,
        "incident_id": str(incident_id) if incident_id else None,
        "device_id": str(device_id) if device_id else None,
        "created_at": alert.delivered_at.isoformat(),
    }))
    return alert
