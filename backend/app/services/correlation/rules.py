"""Correlation rules as data, evaluated by one generic matcher.

Adding a rule is a config change plus a test, not a new code branch.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.db.enums import Severity

#: Weight of each correlation axis. Temporal proximity alone can never reach the
#: link threshold: a shared entity or a matched pattern is always required.
AXIS_WEIGHTS = {"temporal": 0.35, "entity": 0.40, "pattern": 0.25}
LINK_THRESHOLD = 0.45
TAU_SECONDS = 900  # exponential decay constant for temporal proximity

ENTITY_SCORES = {
    "same_device": 1.00,
    "same_destination": 0.85,
    "same_user": 0.70,
    "same_subnet": 0.50,
    "none": 0.00,
}


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    #: Ordered event kinds that must appear, e.g. ("url_scan", "anomaly").
    sequence: tuple[str, ...]
    window_minutes: int
    severity: Severity
    entity_basis: str
    rationale: str
    min_count: int = 1
    #: Optional predicate names the matcher understands.
    trigger_filter: dict = field(default_factory=dict)


RULES: tuple[Rule, ...] = (
    Rule(
        "rule.scan_then_egress",
        "Possible phishing interaction followed by unusual outbound volume",
        ("url_scan", "anomaly"), 30, Severity.CRITICAL, "same_subnet",
        "A link assessed as high risk was scanned shortly before an unusual egress "
        "volume was observed on the monitored network.",
        trigger_filter={"scan_min_band": "HIGH", "anomaly_kinds": ["VOLUME_SPIKE", "RARE_DESTINATION"]},
    ),
    Rule(
        "rule.newdevice_anomaly",
        "Unrecognised device present alongside anomalous network activity",
        ("device_observation", "anomaly"), 60, Severity.HIGH, "same_subnet",
        "A device not previously seen on this network appeared close in time to "
        "anomalous traffic elsewhere on the same subnet.",
        trigger_filter={"anomaly_min_severity": "MEDIUM"},
    ),
    Rule(
        "rule.device_anomaly_cluster",
        "Repeated anomalies on one device",
        ("anomaly", "anomaly"), 360, Severity.MEDIUM, "same_device",
        "The same device produced several anomalies in a short period, suggesting "
        "sustained deviation rather than a one-off reading.",
        min_count=3,
    ),
    Rule(
        "rule.scan_cluster",
        "Cluster of high-risk link scans",
        ("url_scan", "url_scan"), 15, Severity.HIGH, "same_destination",
        "Several links pointing at the same registered domain were assessed as high risk "
        "within a short window.",
        min_count=3, trigger_filter={"scan_min_band": "HIGH"},
    ),
    Rule(
        "rule.portscan_then_conn",
        "Enumeration pattern followed by a new outbound connection",
        ("anomaly", "network_event"), 15, Severity.HIGH, "same_device",
        "Port-scan-shaped activity was followed by a new outbound connection from the "
        "same device.",
        trigger_filter={"anomaly_kinds": ["PORT_SCAN_PATTERN"]},
    ),
    Rule(
        "rule.multi_device_dest",
        "Several devices contacted the same unusual destination",
        ("anomaly", "anomaly"), 30, Severity.HIGH, "same_destination",
        "More than one device contacted a destination not previously observed on this "
        "network within the same window.",
        min_count=3, trigger_filter={"anomaly_kinds": ["RARE_DESTINATION"]},
    ),
)

RULES_BY_ID = {r.id: r for r in RULES}


def temporal_score(delta_seconds: float) -> float:
    """Exponential decay: 6 min apart scores ~0.67, 30 min ~0.14."""
    import math

    return round(math.exp(-abs(delta_seconds) / TAU_SECONDS), 4)


def relation_score(temporal: float, entity_basis: str, pattern_matched: bool) -> float:
    entity = ENTITY_SCORES.get(entity_basis, 0.0)
    # A shared entity is a hard precondition, not just a weighted term. Without it,
    # time plus a matching pattern shape would sum to 0.60 and clear the threshold —
    # which is exactly the coincidence this engine must refuse to report as a link.
    if entity == 0.0:
        return 0.0
    value = (
        AXIS_WEIGHTS["temporal"] * temporal
        + AXIS_WEIGHTS["entity"] * entity
        + AXIS_WEIGHTS["pattern"] * (1.0 if pattern_matched else 0.0)
    )
    return round(value, 3)
