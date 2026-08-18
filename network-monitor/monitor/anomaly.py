"""Live-only detectors: patterns visible in flight that stored buckets cannot show."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

PORTSCAN_PORTS = 15
PORTSCAN_DESTS = 10


class LiveDetector:
    """Sliding-window port-scan shape detector.

    ponytail: in-memory window only, reset on restart. Persistent scan history is
    the backend's job — this catches what only the live stream can see.
    """

    def __init__(self, window_seconds: int = 300) -> None:
        self.window = timedelta(seconds=window_seconds)
        self._seen: dict[str, list[tuple[datetime, str, int]]] = defaultdict(list)

    def observe(self, mac_hash: str, dst_ip: str, dst_port: int,
                when: datetime | None = None) -> None:
        when = when or datetime.now(timezone.utc)
        self._seen[mac_hash].append((when, dst_ip, dst_port))

    def evaluate(self) -> list[dict]:
        now = datetime.now(timezone.utc)
        cutoff = now - self.window
        findings = []
        for mac_hash, entries in self._seen.items():
            recent = [e for e in entries if e[0] >= cutoff]
            self._seen[mac_hash] = recent
            ports = {p for _, _, p in recent}
            dests = {d for _, d, _ in recent}
            if len(ports) >= PORTSCAN_PORTS and len(dests) >= PORTSCAN_DESTS:
                findings.append({
                    "device_mac_hash": mac_hash,
                    "kind": "PORT_SCAN_PATTERN",
                    "severity": "HIGH",
                    "detector": "monitor.live.portscan",
                    "description": (
                        f"Contacted {len(ports)} distinct ports across {len(dests)} "
                        f"destinations within {int(self.window.total_seconds())}s"
                    ),
                    "window_start": cutoff.isoformat(),
                    "window_end": now.isoformat(),
                    "observed_value": float(len(ports)),
                    "baseline_samples": 0,
                    "evidence": {"distinct_ports": len(ports), "distinct_destinations": len(dests)},
                })
        return findings
