"""Per-device traffic counters aggregated into fixed buckets.

Counters only. CyberSentinel never captures, stores or inspects packet payloads.
"""
from __future__ import annotations

import asyncio
import logging
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timedelta, timezone

log = logging.getLogger(__name__)

_CONN_RE = re.compile(
    r"(?P<proto>tcp\d?|udp\d?)\s+\S+\s+\S+\s+(?P<local>\S+)\s+(?P<remote>[\d.]+)\.(?P<port>\d+)"
)


def bucket_start(when: datetime, seconds: int) -> datetime:
    epoch = int(when.timestamp())
    return datetime.fromtimestamp(epoch - (epoch % seconds), tz=timezone.utc)


class TrafficAggregator:
    """Accumulates observations into per-device buckets, flushed on the interval."""

    def __init__(self, bucket_seconds: int = 300) -> None:
        self.bucket_seconds = bucket_seconds
        self._buckets: dict[tuple[str, datetime], dict] = defaultdict(self._empty)

    @staticmethod
    def _empty() -> dict:
        return {
            "bytes_sent": 0, "bytes_received": 0, "packets_sent": 0, "packets_received": 0,
            "connection_count": 0, "destinations": set(), "ports": set(),
            "protocols": defaultdict(int),
        }

    def observe(self, mac_hash: str, *, when: datetime | None = None, bytes_sent: int = 0,
                bytes_received: int = 0, packets_sent: int = 0, packets_received: int = 0,
                destination: str | None = None, port: int | None = None,
                protocol: str | None = None) -> None:
        when = when or datetime.now(timezone.utc)
        key = (mac_hash, bucket_start(when, self.bucket_seconds))
        b = self._buckets[key]
        b["bytes_sent"] += bytes_sent
        b["bytes_received"] += bytes_received
        b["packets_sent"] += packets_sent
        b["packets_received"] += packets_received
        b["connection_count"] += 1
        if destination:
            b["destinations"].add(destination)
        if port is not None:
            b["ports"].add(port)
        if protocol:
            b["protocols"][protocol] += 1

    def flush(self, keep_current: bool = True) -> list[dict]:
        """Emit closed buckets. The in-progress bucket is kept unless forced."""
        now = datetime.now(timezone.utc)
        current = bucket_start(now, self.bucket_seconds)
        out: list[dict] = []
        for (mac_hash, start) in list(self._buckets):
            if keep_current and start == current:
                continue
            b = self._buckets.pop((mac_hash, start))
            out.append({
                "device_mac_hash": mac_hash,
                "bucket_start": start.isoformat(),
                "bucket_seconds": self.bucket_seconds,
                "bytes_sent": b["bytes_sent"],
                "bytes_received": b["bytes_received"],
                "packets_sent": b["packets_sent"],
                "packets_received": b["packets_received"],
                "connection_count": b["connection_count"],
                "unique_destinations": len(b["destinations"]),
                "unique_ports": len(b["ports"]),
                "top_protocols": dict(sorted(b["protocols"].items(), key=lambda kv: -kv[1])[:5]),
            })
        return out


async def sample_connections() -> list[dict]:
    """Snapshot active connections via netstat. Best-effort; absence is not an error."""
    for cmd in (["netstat", "-n"], ["ss", "-tun"]):
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        except (FileNotFoundError, asyncio.TimeoutError, OSError):
            continue
        rows = []
        for line in stdout.decode(errors="replace").splitlines():
            if m := _CONN_RE.search(line):
                rows.append({
                    "protocol": m.group("proto").rstrip("46"),
                    "dst_ip": m.group("remote"),
                    "dst_port": int(m.group("port")),
                })
        return rows
    log.warning("no connection sampler available (netstat/ss missing)")
    return []
