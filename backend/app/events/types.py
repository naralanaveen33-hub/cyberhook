"""Event envelope and catalogue. One name per domain fact, published once."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class EventType(str, Enum):
    URL_SCANNED = "URL_SCANNED"
    THREAT_DETECTED = "THREAT_DETECTED"
    DEVICE_DISCOVERED = "DEVICE_DISCOVERED"
    TRAFFIC_ANOMALY = "TRAFFIC_ANOMALY"
    DEVICE_RISK_CHANGED = "DEVICE_RISK_CHANGED"
    TRAFFIC_UPDATED = "TRAFFIC_UPDATED"
    INCIDENT_CREATED = "INCIDENT_CREATED"
    INCIDENT_UPDATED = "INCIDENT_UPDATED"
    ALERT_RAISED = "ALERT_RAISED"
    ALERT_ACKNOWLEDGED = "ALERT_ACKNOWLEDGED"
    AI_ANALYSIS_READY = "AI_ANALYSIS_READY"
    AI_ANALYSIS_FAILED = "AI_ANALYSIS_FAILED"
    MONITOR_STATUS = "MONITOR_STATUS"
    SCORING_CONFIG_CHANGED = "SCORING_CONFIG_CHANGED"
    AUDIT_LOGGED = "AUDIT_LOGGED"


#: Which WebSocket channel each event fans out to. Events absent from this map
#: are internal-only (correlation input) and never reach a browser.
EVENT_CHANNEL: dict[EventType, str] = {
    EventType.URL_SCANNED: "scans",
    EventType.THREAT_DETECTED: "threats",
    EventType.DEVICE_DISCOVERED: "network",
    EventType.TRAFFIC_ANOMALY: "network",
    EventType.DEVICE_RISK_CHANGED: "network",
    EventType.TRAFFIC_UPDATED: "network",
    EventType.INCIDENT_CREATED: "incidents",
    EventType.INCIDENT_UPDATED: "incidents",
    EventType.ALERT_RAISED: "alerts",
    EventType.ALERT_ACKNOWLEDGED: "alerts",
    EventType.AI_ANALYSIS_READY: "agent",
    EventType.AI_ANALYSIS_FAILED: "agent",
    EventType.MONITOR_STATUS: "system",
    EventType.SCORING_CONFIG_CHANGED: "system",
}

CHANNELS = ("scans", "threats", "network", "incidents", "alerts", "agent", "system")


@dataclass(slots=True)
class Event:
    type: EventType
    payload: dict[str, Any]
    event_id: uuid.UUID = field(default_factory=uuid.uuid4)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_id: uuid.UUID | None = None
    actor: str | None = None

    @property
    def channel(self) -> str | None:
        return EVENT_CHANNEL.get(self.type)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "type": self.type.value,
            "occurred_at": self.occurred_at.isoformat(),
            "correlation_id": str(self.correlation_id) if self.correlation_id else None,
            "actor": self.actor,
            "payload": self.payload,
        }
