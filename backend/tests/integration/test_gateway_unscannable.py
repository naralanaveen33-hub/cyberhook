"""A destination the scanner may not touch is UNKNOWN, not a dead end.

The user must still be able to make an audited choice, and the SSRF policy must
remain exactly as strict — the two are independent.
"""
from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.db.enums import RiskBand, ScanStatus


@pytest.mark.asyncio
class TestUnscannableDestination:
    async def test_private_target_returns_unknown_with_a_decision_token(
        self, client: AsyncClient
    ):
        res = await client.get("/api/v1/gateway", params={"u": "http://localhost:8080/"})
        assert res.status_code == 200, res.text
        body = res.json()

        assert body["risk"]["band"] == RiskBand.UNKNOWN.value
        # UNKNOWN must never be dressed up as a maximal-risk verdict.
        assert body["risk"]["score"] is None
        # The whole point: a token exists, so PROCEED/BACK are actually available.
        assert body["token"]
        assert body["scan_id"]
        assert body["unscannable_reason"]

    async def test_the_reason_is_shown_to_the_user(self, client: AsyncClient):
        res = await client.get("/api/v1/gateway", params={"u": "http://127.0.0.1:9999/"})
        body = res.json()
        assert "not scannable" in body["unscannable_reason"].lower() or \
               "reserved" in body["unscannable_reason"].lower() or \
               "loopback" in body["unscannable_reason"].lower()

    async def test_user_can_proceed_and_the_decision_is_recorded(self, client: AsyncClient):
        res = await client.get("/api/v1/gateway", params={"u": "http://localhost:8080/"})
        body = res.json()

        decision = await client.post("/api/v1/gateway/decision", json={
            "scan_id": body["scan_id"], "action": "PROCEED", "token": body["token"],
        })
        assert decision.status_code == 200, decision.text
        out = decision.json()
        assert out["action"] == "PROCEED"
        # The browser is told where to go; the scanner still never went there.
        assert out["destination"]

    async def test_user_can_go_back(self, client: AsyncClient):
        res = await client.get("/api/v1/gateway", params={"u": "http://localhost:8080/"})
        body = res.json()
        decision = await client.post("/api/v1/gateway/decision", json={
            "scan_id": body["scan_id"], "action": "BACK", "token": body["token"],
        })
        assert decision.status_code == 200
        assert decision.json()["destination"] is None

    async def test_the_scan_is_recorded_as_blocked_never_as_a_completed_assessment(
        self, client: AsyncClient, db
    ):
        from sqlalchemy import select

        from app.db.models import UrlScan

        res = await client.get("/api/v1/gateway", params={"u": "http://192.168.1.1/"})
        scan_id = res.json()["scan_id"]
        scan = await db.get(UrlScan, __import__("uuid").UUID(scan_id))
        assert scan.status is ScanStatus.BLOCKED
        assert scan.risk_band is RiskBand.UNKNOWN
        assert scan.risk_score is None
        assert scan.error_code == "BLOCKED_TARGET"

    async def test_ssrf_policy_is_unchanged_the_scanner_still_refuses(self):
        """The guard itself must still reject; only the gateway's handling changed."""
        from app.core.errors import ScanRejected
        from app.services.url_scanner.validator import resolve_and_guard

        for host in ["localhost", "127.0.0.1", "192.168.1.1", "10.0.0.1", "169.254.169.254"]:
            with pytest.raises(ScanRejected):
                resolve_and_guard(host)

    async def test_authenticated_scan_api_still_refuses_outright(
        self, client: AsyncClient, analyst
    ):
        """Only the gateway offers the user a choice; POST /scans stays a hard 422."""
        res = await client.post(
            "/api/v1/scans", json={"url": "http://localhost:8080/"}, headers=analyst,
        )
        assert res.status_code == 422

    async def test_a_non_navigable_scheme_is_still_refused(self, client: AsyncClient):
        """UNKNOWN-with-choice applies to unreachable web links, not to junk."""
        res = await client.get("/api/v1/gateway", params={"u": "javascript:alert(1)"})
        assert res.status_code == 422
