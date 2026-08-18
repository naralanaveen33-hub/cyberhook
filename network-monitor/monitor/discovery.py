"""Passive device discovery. Metadata only — no payload capture, ever."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import subprocess

log = logging.getLogger(__name__)

_ARP_RE = re.compile(
    r"\(?(?P<ip>\d+\.\d+\.\d+\.\d+)\)?\s+at\s+(?P<mac>[0-9a-f:]{11,17})", re.I
)

#: Minimal OUI table for display. Absence yields None, never a guess.
_OUI = {
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:1b:63": "Apple", "ac:bc:32": "Apple", "f0:18:98": "Apple", "a4:83:e7": "Apple",
    "24:0a:c4": "Espressif", "8c:aa:b5": "Espressif", "cc:50:e3": "Espressif",
    "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU",
}


def hash_mac(mac: str, salt: str) -> str:
    return hashlib.sha256(f"{mac.strip().lower()}|{salt}".encode()).hexdigest()


def vendor_for(mac: str) -> str | None:
    return _OUI.get(mac.lower()[:8])


def in_scope(ip: str, networks) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


async def arp_scan(networks, salt: str) -> list[dict]:
    """Read the local ARP cache. Passive: no probes are emitted."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "arp", "-a",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
    except (FileNotFoundError, asyncio.TimeoutError, OSError) as e:
        log.warning("arp unavailable: %s", type(e).__name__)
        return []

    devices: list[dict] = []
    for line in stdout.decode(errors="replace").splitlines():
        m = _ARP_RE.search(line)
        if not m:
            continue
        ip, mac = m.group("ip"), m.group("mac")
        if not in_scope(ip, networks):
            continue  # outside the authorized allowlist: never recorded
        hostname = None
        if host_match := re.match(r"^([^\s(]+)\s+\(", line):
            candidate = host_match.group(1)
            hostname = candidate if candidate != "?" else None
        devices.append({
            "mac_hash": hash_mac(mac, salt),
            "vendor": vendor_for(mac),
            "hostname": hostname,
            "ip": ip,
            "source": "arp",
        })
    return devices
