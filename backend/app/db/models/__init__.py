"""All ORM models. Importing this module registers every table on Base.metadata."""
from app.db.models.ai import AIAnalysis, Recommendation, Report  # noqa: F401
from app.db.models.audit import AuditLog  # noqa: F401
from app.db.models.config import ScoringConfig, ToolConfig  # noqa: F401
from app.db.models.device import Device, DeviceObservation  # noqa: F401
from app.db.models.incident import Alert, Incident, IncidentEvent  # noqa: F401
from app.db.models.network import Anomaly, NetworkEvent, TrafficStatistic  # noqa: F401
from app.db.models.scan import SecuritySignal, ThreatDetection, UrlFeature, UrlScan  # noqa: F401
from app.db.models.user import RefreshToken, User  # noqa: F401

__all__ = [
    "AIAnalysis", "Recommendation", "Report", "AuditLog", "ScoringConfig", "ToolConfig",
    "Device", "DeviceObservation", "Alert", "Incident", "IncidentEvent",
    "Anomaly", "NetworkEvent", "TrafficStatistic",
    "SecuritySignal", "ThreatDetection", "UrlFeature", "UrlScan", "RefreshToken", "User",
]
