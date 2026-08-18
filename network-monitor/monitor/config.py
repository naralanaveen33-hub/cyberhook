"""Monitor configuration and the authorization gate.

The gate is a startup precondition, not a filter: an unauthorized CIDR stops the
process rather than being quietly skipped later.
"""
from __future__ import annotations

import ipaddress
import sys

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class MonitorSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore")

    monitor_id: str = "monitor-1"
    backend_url: str = "http://backend:8000"
    service_token: str = "change-me-service-token"

    #: Explicit operator allowlist. Empty means the monitor refuses to start.
    authorized_cidrs: list[str] = []
    #: Recorded in the backend audit log as the operator's authorization statement.
    authorization_ack: str = ""

    interval_seconds: int = 60
    bucket_seconds: int = 300
    interface: str = ""

    #: "live" observes the local network; "fixture" replays a scripted capture and
    #: touches no interface at all. The demo runs in fixture mode by default.
    mode: str = "fixture"
    fixture_path: str = "fixtures/demo_scenario.json"
    fixture_loop: bool = False

    log_level: str = "INFO"

    @field_validator("authorized_cidrs", mode="before")
    @classmethod
    def _split(cls, v):
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return v

    def validate_authorization(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        if self.mode == "fixture":
            return []
        if not self.authorized_cidrs:
            print(
                "REFUSING TO START: no AUTHORIZED_CIDRS configured.\n"
                "CyberSentinel monitors only networks you are explicitly authorized to monitor.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        if not self.authorization_ack.strip():
            print(
                "REFUSING TO START: AUTHORIZATION_ACK is empty.\n"
                "Set it to a statement of who authorized monitoring of these networks; "
                "it is written to the audit log.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        networks = []
        for cidr in self.authorized_cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                print(f"REFUSING TO START: '{cidr}' is not a valid CIDR", file=sys.stderr)
                raise SystemExit(2) from None
            if net.is_global:
                print(
                    f"REFUSING TO START: {cidr} is a public range. This tool monitors "
                    "local networks under your control only.",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            networks.append(net)
        return networks


settings = MonitorSettings()
