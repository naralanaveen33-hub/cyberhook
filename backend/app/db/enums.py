"""Domain enums. Backed by native PostgreSQL enum types."""
from __future__ import annotations

from enum import Enum


class StrEnum(str, Enum):
    def __str__(self) -> str:
        return self.value


class UserRole(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"

    @property
    def rank(self) -> int:
        return {"viewer": 0, "analyst": 1, "admin": 2}[self.value]


class RiskBand(StrEnum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(self.value)


class ScanStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


class GatewayAction(StrEnum):
    NONE = "NONE"
    BACK = "BACK"
    PROCEED = "PROCEED"


class ThreatCategory(StrEnum):
    PHISHING = "PHISHING"
    MALWARE_DISTRIBUTION = "MALWARE_DISTRIBUTION"
    SCAM = "SCAM"
    TYPOSQUAT = "TYPOSQUAT"
    SUSPICIOUS_REDIRECT = "SUSPICIOUS_REDIRECT"
    CREDENTIAL_HARVEST = "CREDENTIAL_HARVEST"
    NEWLY_REGISTERED = "NEWLY_REGISTERED"
    ANONYMISED_INFRA = "ANONYMISED_INFRA"
    UNCLASSIFIED = "UNCLASSIFIED"


class SignalKind(StrEnum):
    LEXICAL = "LEXICAL"
    DOMAIN_AGE = "DOMAIN_AGE"
    DNS = "DNS"
    TLS = "TLS"
    REDIRECT = "REDIRECT"
    REPUTATION = "REPUTATION"
    HOSTING = "HOSTING"
    CONTENT = "CONTENT"
    BEHAVIOURAL = "BEHAVIOURAL"


class DeviceStatus(StrEnum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    QUARANTINED = "QUARANTINED"
    UNKNOWN = "UNKNOWN"


class AnomalyKind(StrEnum):
    VOLUME_SPIKE = "VOLUME_SPIKE"
    NEW_DEVICE = "NEW_DEVICE"
    PORT_SCAN_PATTERN = "PORT_SCAN_PATTERN"
    OFF_HOURS_ACTIVITY = "OFF_HOURS_ACTIVITY"
    RARE_DESTINATION = "RARE_DESTINATION"
    PROTOCOL_DEVIATION = "PROTOCOL_DEVIATION"
    CONNECTION_BURST = "CONNECTION_BURST"


class IncidentStatus(StrEnum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AlertStatus(StrEnum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    DISMISSED = "DISMISSED"


class AnalysisKind(StrEnum):
    URL_EXPLANATION = "URL_EXPLANATION"
    DEVICE_ASSESSMENT = "DEVICE_ASSESSMENT"
    INCIDENT_INVESTIGATION = "INCIDENT_INVESTIGATION"
    SECURITY_STORY = "SECURITY_STORY"


class ReportKind(StrEnum):
    INCIDENT = "INCIDENT"
    DAILY_SUMMARY = "DAILY_SUMMARY"
    WEEKLY_SUMMARY = "WEEKLY_SUMMARY"
    SCAN_REPORT = "SCAN_REPORT"
    CUSTOM = "CUSTOM"


class ReportStatus(StrEnum):
    QUEUED = "QUEUED"
    GENERATING = "GENERATING"
    READY = "READY"
    FAILED = "FAILED"


class NetEventType(StrEnum):
    DEVICE_JOINED = "DEVICE_JOINED"
    DEVICE_LEFT = "DEVICE_LEFT"
    NEW_CONNECTION = "NEW_CONNECTION"
    PORT_ACTIVITY = "PORT_ACTIVITY"
    DNS_QUERY = "DNS_QUERY"
    PROTOCOL_EVENT = "PROTOCOL_EVENT"


def band_for_score(score: int) -> RiskBand:
    """Single source of truth for the band cut-offs used across the codebase."""
    if score <= 20:
        return RiskBand.LOW
    if score <= 50:
        return RiskBand.MEDIUM
    if score <= 75:
        return RiskBand.HIGH
    return RiskBand.CRITICAL


def severity_for_band(band: RiskBand) -> Severity:
    return {
        RiskBand.UNKNOWN: Severity.INFO,
        RiskBand.LOW: Severity.LOW,
        RiskBand.MEDIUM: Severity.MEDIUM,
        RiskBand.HIGH: Severity.HIGH,
        RiskBand.CRITICAL: Severity.CRITICAL,
    }[band]
