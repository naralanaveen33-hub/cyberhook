"""Generates the controlled demo capture.

Deterministic (seeded) so the demo is reproducible. Timestamps are relative to a
fixed base and rebased onto the current clock at replay time.
"""
from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SALT = "change-me-service-token"  # must match the monitor's service_token in the demo env
BASE = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
rng = random.Random(20260101)


def mac_hash(mac: str) -> str:
    return hashlib.sha256(f"{mac.lower()}|{SALT}".encode()).hexdigest()


KNOWN = [
    {"mac": "b8:27:eb:11:22:33", "vendor": "Raspberry Pi", "hostname": "pi-sensor", "ip": "192.168.50.10"},
    {"mac": "a4:83:e7:44:55:66", "vendor": "Apple", "hostname": "workstation", "ip": "192.168.50.11"},
    {"mac": "00:50:56:77:88:99", "vendor": "VMware", "hostname": "lab-vm", "ip": "192.168.50.12"},
]
INTRUDER = {"mac": "24:0a:c4:de:ad:01", "vendor": "Espressif", "hostname": None, "ip": "192.168.50.57"}

NORMAL_DESTS = ["93.184.216.34", "151.101.1.140", "142.250.185.78", "104.16.132.229"]
RARE_DEST = "203.0.113.9"


def device_entry(d: dict) -> dict:
    return {"mac_hash": mac_hash(d["mac"]), "vendor": d["vendor"], "hostname": d["hostname"],
            "ip": d["ip"], "source": "arp"}


def build() -> dict:
    batches = []

    # --- Phase A: seven days of ordinary behaviour, four buckets a day.
    # This is what gives the spiking device a real baseline (28 samples) so the
    # anomaly is reported with a stated sample count rather than as a bare claim.
    for day in range(7):
        for slot in range(4):
            when = BASE + timedelta(days=day, hours=slot * 4)
            traffic, events = [], []
            for d in KNOWN:
                mh = mac_hash(d["mac"])
                sent = rng.randint(180_000, 260_000)
                traffic.append({
                    "device_mac_hash": mh,
                    "bucket_start": when.isoformat(),
                    "bucket_seconds": 300,
                    "bytes_sent": sent,
                    "bytes_received": rng.randint(400_000, 900_000),
                    "packets_sent": sent // 1400,
                    "packets_received": rng.randint(400, 800),
                    "connection_count": rng.randint(5, 12),
                    "unique_destinations": rng.randint(2, 4),
                    "unique_ports": rng.randint(2, 3),
                    "top_protocols": {"tcp": 8, "udp": 2},
                })
                for dest in rng.sample(NORMAL_DESTS, 2):
                    events.append({
                        "device_mac_hash": mh, "event_type": "NEW_CONNECTION",
                        "occurred_at": when.isoformat(), "dst_ip": dest, "dst_port": 443,
                        "protocol": "tcp", "bytes_sent": sent // 2,
                    })
            batches.append({
                "collected_at": when.isoformat(),
                "authorized_cidrs": ["192.168.50.0/24"],
                "devices": [device_entry(d) for d in KNOWN],
                "events": events, "traffic": traffic,
            })

    # --- Phase B: an unknown device joins the network.
    join = BASE + timedelta(days=7, hours=1)
    batches.append({
        "collected_at": join.isoformat(),
        "authorized_cidrs": ["192.168.50.0/24"],
        "devices": [device_entry(d) for d in KNOWN] + [device_entry(INTRUDER)],
        "events": [{
            "device_mac_hash": mac_hash(INTRUDER["mac"]), "event_type": "DEVICE_JOINED",
            "occurred_at": join.isoformat(), "protocol": "arp",
        }],
        "traffic": [],
    })

    # --- Phase C: shortly afterwards a *known* workstation sends an unusual
    # volume to a destination never seen anywhere on this network before.
    #
    # The spike is deliberately placed on a device that HAS a baseline (28 buckets):
    # the brand-new device has none, so no volume claim could honestly be made about
    # it. The two facts stay separate events, correlated on subnet + time, never
    # asserted as cause and effect.
    spike = join + timedelta(minutes=6)
    intruder_hash = mac_hash(INTRUDER["mac"])
    spiker_hash = mac_hash(KNOWN[1]["mac"])
    batches.append({
        "collected_at": spike.isoformat(),
        "authorized_cidrs": ["192.168.50.0/24"],
        "devices": [device_entry(d) for d in KNOWN] + [device_entry(INTRUDER)],
        "events": [
            {"device_mac_hash": spiker_hash, "event_type": "NEW_CONNECTION",
             "occurred_at": spike.isoformat(), "dst_ip": RARE_DEST, "dst_port": 8443,
             "protocol": "tcp", "bytes_sent": 4_120_399_100, "packet_count": 2_900_000},
        ],
        "traffic": [{
            "device_mac_hash": spiker_hash,
            "bucket_start": spike.isoformat(), "bucket_seconds": 300,
            "bytes_sent": 4_120_399_100, "bytes_received": 4_021_000,
            "packets_sent": 2_900_000, "packets_received": 40_000,
            "connection_count": 88, "unique_destinations": 3, "unique_ports": 2,
            "top_protocols": {"tcp": 88},
        }],
    })

    return {
        "name": "CyberSentinel controlled demo",
        "description": (
            "Seven days of ordinary traffic on an authorized lab network, then an unknown "
            "device joins and sends an unusual volume to a previously unseen destination. "
            "Synthetic data only; no real network is observed."
        ),
        "network": "192.168.50.0/24",
        "salt_note": "mac_hash values assume SERVICE_TOKEN=change-me-service-token",
        "batches": batches,
    }


if __name__ == "__main__":
    out = Path(__file__).with_name("demo_scenario.json")
    payload = build()
    out.write_text(json.dumps(payload, indent=2))
    buckets = sum(len(b["traffic"]) for b in payload["batches"])
    print(f"wrote {out.name}: {len(payload['batches'])} batches, {buckets} traffic buckets")
