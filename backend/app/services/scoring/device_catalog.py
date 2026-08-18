"""Device risk signal catalogue. Same engine, different facts."""
from __future__ import annotations

from dataclasses import dataclass, field

from app.db.enums import SignalKind
from app.services.scoring.catalog import DEFAULT_THRESHOLDS, Evaluation, Signal, UNAVAILABLE, rising

#: Anomaly-derived signals need a baseline before they mean anything.
MIN_BASELINE_SAMPLES = 20

#: Higher floor than the URL catalogue: the baseline-gated signals carry 64 of the
#: 133 catalogue points, so a device without a baseline sits at 0.519 coverage and
#: must still land in UNKNOWN rather than a confident band.
#: Every device signal is BEHAVIOURAL, so the observational-family gate does not
#: apply here; the baseline-sample requirement plays the same role.
DEVICE_THRESHOLDS = {**DEFAULT_THRESHOLDS, "min_coverage": 0.55, "require_observation": []}


@dataclass
class DeviceFacts:
    """Flat fact sheet assembled by the device risk service."""

    is_authorized: bool = True
    first_seen_hours: float | None = None
    hostname_known: bool = True
    baseline_samples: int = 0
    high_anomalies_24h: int = 0
    medium_anomalies_24h: int = 0
    portscan_24h: bool = False
    rare_destination_ratio: float | None = None
    off_hours_ratio: float | None = None
    protocol_deviation: bool = False
    open_incidents: int = 0
    unavailable: list[str] = field(default_factory=list)

    @property
    def baseline_sufficient(self) -> bool:
        return self.baseline_samples >= MIN_BASELINE_SAMPLES


def _needs_baseline(fn):
    def _inner(f: DeviceFacts) -> Evaluation:
        if not f.baseline_sufficient:
            return UNAVAILABLE  # a young device is UNKNOWN, never a confident LOW
        return fn(f)

    return _inner


DEVICE_SIGNALS: tuple[Signal, ...] = (
    Signal("ANOMALY_RECENT_HIGH", SignalKind.BEHAVIOURAL, 24.0, "anomaly",
           "{observed} high-severity anomaly/anomalies in the last 24h",
           _needs_baseline(lambda f: Evaluation(
               rising(f.high_anomalies_24h, 0, 3), str(f.high_anomalies_24h), "1"))),
    Signal("DEVICE_UNAUTHORIZED", SignalKind.BEHAVIOURAL, 20.0, "device",
           "Device has not been marked as known by an operator",
           lambda f: Evaluation(1.0 if not f.is_authorized else 0.0,
                                str(not f.is_authorized).lower(), "false")),
    Signal("PORT_SCAN_PATTERN", SignalKind.BEHAVIOURAL, 18.0, "anomaly",
           "Port-scan-shaped activity observed in the last 24h",
           lambda f: Evaluation(1.0 if f.portscan_24h else 0.0,
                                str(f.portscan_24h).lower(), "false")),
    Signal("INCIDENT_INVOLVEMENT", SignalKind.BEHAVIOURAL, 15.0, "device",
           "Referenced by {observed} open incident(s)",
           lambda f: Evaluation(rising(f.open_incidents, 0, 3), str(f.open_incidents), "1")),
    Signal("NEW_DEVICE_24H", SignalKind.BEHAVIOURAL, 12.0, "device",
           "First seen {observed}h ago (threshold {threshold}h)",
           lambda f: UNAVAILABLE if f.first_seen_hours is None else Evaluation(
               max(0.0, min(1.0, (24 - f.first_seen_hours) / 24)),
               f"{f.first_seen_hours:.1f}", "24")),
    Signal("RARE_DESTINATIONS", SignalKind.BEHAVIOURAL, 12.0, "anomaly",
           "{observed} of destinations are unseen network-wide (threshold {threshold})",
           _needs_baseline(lambda f: UNAVAILABLE if f.rare_destination_ratio is None else Evaluation(
               rising(f.rare_destination_ratio, 0.1, 0.6),
               f"{f.rare_destination_ratio:.2f}", "0.10"))),
    Signal("PROTOCOL_DEVIATION", SignalKind.BEHAVIOURAL, 10.0, "anomaly",
           "Protocol outside this device's own 30-day history",
           _needs_baseline(lambda f: Evaluation(1.0 if f.protocol_deviation else 0.0,
                                                str(f.protocol_deviation).lower(), "false"))),
    Signal("ANOMALY_RECENT_MEDIUM", SignalKind.BEHAVIOURAL, 10.0, "anomaly",
           "{observed} medium-severity anomaly/anomalies in the last 24h",
           _needs_baseline(lambda f: Evaluation(
               rising(f.medium_anomalies_24h, 0, 5), str(f.medium_anomalies_24h), "2"))),
    Signal("OFF_HOURS_ACTIVITY", SignalKind.BEHAVIOURAL, 8.0, "anomaly",
           "{observed} of traffic falls outside the configured active window",
           _needs_baseline(lambda f: UNAVAILABLE if f.off_hours_ratio is None else Evaluation(
               rising(f.off_hours_ratio, 0.1, 0.5), f"{f.off_hours_ratio:.2f}", "0.10"))),
    Signal("UNRESOLVED_HOSTNAME", SignalKind.BEHAVIOURAL, 4.0, "device",
           "No hostname resolved after more than 24h of presence",
           lambda f: Evaluation(
               1.0 if (not f.hostname_known and (f.first_seen_hours or 0) > 24) else 0.0,
               str(not f.hostname_known).lower(), "false")),
)

DEVICE_SIGNALS_BY_CODE = {s.code: s for s in DEVICE_SIGNALS}
