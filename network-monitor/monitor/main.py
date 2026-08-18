"""Monitor entry point.

Two modes:
  live    — passive observation of explicitly authorized local CIDRs
  fixture — replays a scripted capture and touches no network interface at all
"""
from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from monitor import __version__
from monitor.anomaly import LiveDetector
from monitor.client import BackendClient
from monitor.config import settings
from monitor.discovery import arp_scan, hash_mac
from monitor.traffic import TrafficAggregator, bucket_start, sample_connections

log = logging.getLogger("monitor")


def configure_logging() -> None:
    logging.basicConfig(
        level=settings.log_level.upper(),
        format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","message":"%(message)s"}',
    )


class Monitor:
    def __init__(self) -> None:
        self.networks = settings.validate_authorization()
        self.client = BackendClient(settings.backend_url, settings.service_token)
        self.aggregator = TrafficAggregator(settings.bucket_seconds)
        self.live = LiveDetector()
        self.started = time.monotonic()
        self._mac_index: dict[str, str] = {}

    # --- live mode -----------------------------------------------------------

    async def collect_live(self) -> dict:
        devices = await arp_scan(self.networks, settings.service_token)
        for dev in devices:
            self._mac_index[dev["ip"]] = dev["mac_hash"]

        events = []
        now = datetime.now(timezone.utc)
        for conn in await sample_connections():
            # Only connections attributable to an in-scope device are recorded.
            mac_hash = next(iter(self._mac_index.values()), None) if len(self._mac_index) == 1 else None
            if mac_hash is None:
                continue
            events.append({
                "device_mac_hash": mac_hash,
                "event_type": "NEW_CONNECTION",
                "occurred_at": now.isoformat(),
                "dst_ip": conn["dst_ip"],
                "dst_port": conn["dst_port"],
                "protocol": conn["protocol"],
            })
            self.aggregator.observe(
                mac_hash, destination=conn["dst_ip"], port=conn["dst_port"],
                protocol=conn["protocol"],
            )
            self.live.observe(mac_hash, conn["dst_ip"], conn["dst_port"])

        return {
            "batch_id": str(uuid.uuid4()),
            "collected_at": now.isoformat(),
            "authorized_cidrs": settings.authorized_cidrs,
            "devices": devices,
            "events": events,
            "traffic": self.aggregator.flush(),
        }

    # --- fixture mode --------------------------------------------------------

    def load_fixture(self) -> list[dict]:
        path = Path(settings.fixture_path)
        if not path.is_absolute():
            path = Path(__file__).resolve().parents[1] / path
        if not path.exists():
            log.error("fixture not found: %s", path)
            return []
        data = json.loads(path.read_text())
        return data.get("batches", [])

    @staticmethod
    def _rebase(batch: dict, offset: timedelta) -> dict:
        """Shift a fixture's relative timestamps onto the current clock."""
        def shift(value: str | None) -> str:
            if not value:
                return datetime.now(timezone.utc).isoformat()
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return (dt + offset).isoformat()

        out = json.loads(json.dumps(batch))
        out["batch_id"] = str(uuid.uuid4())
        out["collected_at"] = shift(out.get("collected_at"))
        out["authorized_cidrs"] = settings.authorized_cidrs
        for ev in out.get("events", []):
            ev["occurred_at"] = shift(ev.get("occurred_at"))
        for tr in out.get("traffic", []):
            when = datetime.fromisoformat(tr["bucket_start"].replace("Z", "+00:00")) + offset
            tr["bucket_start"] = bucket_start(when, tr.get("bucket_seconds", 300)).isoformat()
        return out

    # --- loop ----------------------------------------------------------------

    async def run(self) -> None:
        log.info("monitor %s starting in %s mode", __version__, settings.mode)
        if settings.mode == "live":
            log.info("authorized CIDRs: %s", settings.authorized_cidrs)
            log.info("authorization: %s", settings.authorization_ack)
        await self.client.heartbeat({
            "monitor_id": settings.monitor_id,
            "authorized_cidrs": settings.authorized_cidrs,
            "mode": settings.mode,
            "dropped_batches": 0,
            "uptime_seconds": 0,
        })

        if settings.mode == "fixture":
            await self._run_fixture()
        else:
            await self._run_live()

    async def _run_fixture(self) -> None:
        batches = self.load_fixture()
        if not batches:
            log.error("no fixture batches to replay")
            return
        while True:
            base = datetime.fromisoformat(
                batches[0]["collected_at"].replace("Z", "+00:00")
            )
            offset = datetime.now(timezone.utc) - base
            for i, batch in enumerate(batches, 1):
                payload = self._rebase(batch, offset)
                result = await self.client.send_observations(payload)
                log.info("fixture batch %d/%d sent: %s", i, len(batches), result)
                await asyncio.sleep(settings.interval_seconds)
            if not settings.fixture_loop:
                log.info("fixture replay complete")
                return

    async def _run_live(self) -> None:
        while True:
            try:
                batch = await self.collect_live()
                await self.client.send_observations(batch)
                if findings := self.live.evaluate():
                    await self.client.send_anomalies({
                        "batch_id": str(uuid.uuid4()),
                        "authorized_cidrs": settings.authorized_cidrs,
                        "anomalies": findings,
                    })
                await self.client.heartbeat({
                    "monitor_id": settings.monitor_id,
                    "authorized_cidrs": settings.authorized_cidrs,
                    "mode": settings.mode,
                    "dropped_batches": self.client.dropped,
                    "uptime_seconds": time.monotonic() - self.started,
                })
            except Exception:
                log.exception("collection cycle failed")
            await asyncio.sleep(settings.interval_seconds)


def main() -> int:
    configure_logging()
    try:
        asyncio.run(Monitor().run())
    except KeyboardInterrupt:
        log.info("monitor stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
