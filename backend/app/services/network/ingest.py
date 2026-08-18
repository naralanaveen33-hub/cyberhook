"""Ingestion of monitor batches. Authorization is re-checked on this side too."""
from __future__ import annotations

import ipaddress
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core.config import settings
from app.core.errors import Forbidden
from app.db.enums import DeviceStatus, NetEventType
from app.db.models import Device, DeviceObservation, NetworkEvent, TrafficStatistic
from app.events import Event, EventType, bus

log = logging.getLogger(__name__)


def assert_authorized(claimed_cidrs: list[str]) -> None:
    """Both ends must agree on the authorized scope, or the batch is refused."""
    configured = set(settings.authorized_cidrs)
    if not configured:
        raise Forbidden(
            "No AUTHORIZED_CIDRS configured on the server; monitoring input is refused."
        )
    if set(claimed_cidrs) - configured:
        raise Forbidden(
            f"Monitor claims CIDRs outside the server allowlist: "
            f"{sorted(set(claimed_cidrs) - configured)}"
        )


def in_authorized_scope(ip: str | None) -> bool:
    if not ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(c, strict=False) for c in settings.authorized_cidrs)


async def _upsert_device(db: AsyncSession, payload: dict, batch_id: uuid.UUID,
                         observed_at: datetime) -> tuple[Device, bool]:
    mac_hash = payload["mac_hash"]
    device = await db.scalar(select(Device).where(Device.mac_hash == mac_hash))
    is_new = device is None
    if is_new:
        device = Device(
            id=uuid.uuid4(),
            mac_hash=mac_hash,
            vendor=payload.get("vendor"),
            hostname=payload.get("hostname"),
            last_ip=payload.get("ip"),
            status=DeviceStatus.ACTIVE,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
        )
        db.add(device)
        await db.flush()
    else:
        device.last_seen_at = max(device.last_seen_at, observed_at)
        device.status = DeviceStatus.ACTIVE
        if payload.get("ip"):
            device.last_ip = payload["ip"]
        if payload.get("hostname") and not device.hostname:
            device.hostname = payload["hostname"]
        if payload.get("vendor") and not device.vendor:
            device.vendor = payload["vendor"]

    db.add(DeviceObservation(
        device_id=device.id,
        observed_at=observed_at,
        ip_address=payload.get("ip"),
        interface=payload.get("interface"),
        signal_source=payload.get("source", "passive"),
        rtt_ms=payload.get("rtt_ms"),
        is_new_device=is_new,
        batch_id=batch_id,
        raw_metadata=payload.get("metadata") or {},
    ))
    return device, is_new


async def ingest_batch(db: AsyncSession, payload: dict) -> dict:
    assert_authorized(payload.get("authorized_cidrs") or [])
    batch_id = uuid.UUID(payload["batch_id"])
    collected = _parse_ts(payload.get("collected_at"))

    by_mac: dict[str, Device] = {}
    new_devices: list[Device] = []
    skipped = 0

    for dev in payload.get("devices", []):
        if not in_authorized_scope(dev.get("ip")):
            skipped += 1
            continue
        device, is_new = await _upsert_device(db, dev, batch_id, collected)
        by_mac[dev["mac_hash"]] = device
        if is_new:
            new_devices.append(device)

    events = 0
    for ev in payload.get("events", []):
        device = by_mac.get(ev.get("device_mac_hash", ""))
        if device is None and ev.get("device_mac_hash"):
            device = await db.scalar(select(Device).where(Device.mac_hash == ev["device_mac_hash"]))
        db.add(NetworkEvent(
            device_id=device.id if device else None,
            event_type=NetEventType(ev.get("event_type", "NEW_CONNECTION")),
            occurred_at=_parse_ts(ev.get("occurred_at")),
            src_ip=ev.get("src_ip"),
            dst_ip=ev.get("dst_ip"),
            dst_port=ev.get("dst_port"),
            protocol=ev.get("protocol"),
            dst_hostname=ev.get("dst_hostname"),
            bytes_sent=ev.get("bytes_sent"),
            bytes_received=ev.get("bytes_received"),
            packet_count=ev.get("packet_count"),
            batch_id=batch_id,
            correlation_id=batch_id,
            details=ev.get("details") or {},
            created_at=datetime.now(timezone.utc),
        ))
        events += 1

    buckets = 0
    for tr in payload.get("traffic", []):
        device = by_mac.get(tr.get("device_mac_hash", ""))
        if device is None:
            device = await db.scalar(
                select(Device).where(Device.mac_hash == tr.get("device_mac_hash", ""))
            )
        if device is None:
            continue
        await _upsert_traffic(db, device.id, tr)
        buckets += 1

    await db.flush()

    for device in new_devices:
        await bus.publish(Event(EventType.DEVICE_DISCOVERED, {
            "device_id": str(device.id), "label": device.display_name,
            "vendor": device.vendor, "ip": str(device.last_ip) if device.last_ip else None,
            "first_seen": device.first_seen_at.isoformat(), "is_new": True,
        }, correlation_id=batch_id))

    if buckets:
        await bus.publish(Event(EventType.TRAFFIC_UPDATED, {
            "batch_id": str(batch_id), "buckets": buckets, "devices": len(by_mac),
        }, correlation_id=batch_id))

    log.info("monitor batch ingested", extra={
        "batch_id": str(batch_id), "devices": len(by_mac), "new": len(new_devices),
        "events": events, "buckets": buckets, "skipped_out_of_scope": skipped,
    })
    return {"devices": len(by_mac), "new_devices": len(new_devices), "events": events,
            "traffic_buckets": buckets, "skipped_out_of_scope": skipped,
            "device_ids": {m: str(d.id) for m, d in by_mac.items()}}


async def _upsert_traffic(db: AsyncSession, device_id: uuid.UUID, tr: dict) -> None:
    values = dict(
        device_id=device_id,
        bucket_start=_parse_ts(tr["bucket_start"]),
        bucket_seconds=tr.get("bucket_seconds", 300),
        bytes_sent=tr.get("bytes_sent", 0),
        bytes_received=tr.get("bytes_received", 0),
        packets_sent=tr.get("packets_sent", 0),
        packets_received=tr.get("packets_received", 0),
        connection_count=tr.get("connection_count", 0),
        unique_destinations=tr.get("unique_destinations", 0),
        unique_ports=tr.get("unique_ports", 0),
        top_protocols=tr.get("top_protocols") or {},
        created_at=datetime.now(timezone.utc),
    )
    if db.bind and db.bind.dialect.name == "postgresql":
        stmt = pg_insert(TrafficStatistic).values(**values)
        await db.execute(stmt.on_conflict_do_update(
            index_elements=["device_id", "bucket_start", "bucket_seconds"],
            set_={k: stmt.excluded[k] for k in
                  ("bytes_sent", "bytes_received", "packets_sent", "packets_received",
                   "connection_count", "unique_destinations", "unique_ports", "top_protocols")},
        ))
        return
    existing = await db.scalar(
        select(TrafficStatistic).where(
            TrafficStatistic.device_id == device_id,
            TrafficStatistic.bucket_start == values["bucket_start"],
            TrafficStatistic.bucket_seconds == values["bucket_seconds"],
        )
    )
    if existing:
        for k, v in values.items():
            setattr(existing, k, v)
    else:
        db.add(TrafficStatistic(**values))


def _parse_ts(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
