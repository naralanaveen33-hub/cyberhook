"""Authenticated client for the backend internal API."""
from __future__ import annotations

import logging

import httpx

log = logging.getLogger(__name__)


class BackendClient:
    def __init__(self, base_url: str, service_token: str, timeout: float = 15.0) -> None:
        self._base = base_url.rstrip("/")
        self._headers = {"X-Service-Token": service_token, "Content-Type": "application/json"}
        self._timeout = timeout
        self.dropped = 0

    async def _post(self, path: str, payload: dict) -> dict | None:
        url = f"{self._base}/api/v1/internal/{path}"
        try:
            async with httpx.AsyncClient(timeout=self._timeout, trust_env=False) as client:
                resp = await client.post(url, json=payload, headers=self._headers)
        except httpx.HTTPError as e:
            self.dropped += 1
            log.warning("backend unreachable (%s): %s", path, type(e).__name__)
            return None
        if resp.status_code == 403:
            # The server disagrees about scope. That is a stop condition, not a retry.
            log.error("backend refused batch: %s", resp.text[:300])
            self.dropped += 1
            return None
        if resp.status_code >= 400:
            self.dropped += 1
            log.warning("backend rejected %s: %s %s", path, resp.status_code, resp.text[:200])
            return None
        return resp.json()

    async def send_observations(self, payload: dict) -> dict | None:
        return await self._post("observations", payload)

    async def send_anomalies(self, payload: dict) -> dict | None:
        return await self._post("anomalies", payload)

    async def heartbeat(self, payload: dict) -> dict | None:
        return await self._post("heartbeat", payload)
