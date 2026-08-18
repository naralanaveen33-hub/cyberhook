"""The link gateway: interstitial data + the audited BACK/PROCEED decision.

The server never navigates on the user's behalf. PROCEED returns the destination
URL to the client, which performs the navigation itself, and the decision is
written to the audit log either way.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Query, Request
from sqlalchemy import desc, select

from app.core.config import settings
from app.core.deps import DB, client_ip, current_user
from app.core.errors import Forbidden, NotFound, ScanRejected
from app.core.ratelimit import limiter
from app.core.security import gateway_token, verify_gateway_token
from app.db.enums import GatewayAction, RiskBand
from app.db.models import AIAnalysis, SecuritySignal, ThreatDetection, UrlScan
from app.schemas.scan import GatewayDecision, ScanResult
from app.services import audit
from app.services.url_scanner.orchestrator import scan_url

#: Bound on how long the interstitial will wait for a fresh AI explanation
#: before telling the client to poll again. The scan verdict itself never
#: waits on this — it is already returned by GET /gateway.
_EXPLAIN_TIMEOUT_SECONDS = 15

router = APIRouter(prefix="/gateway", tags=["gateway"])

#: How the interstitial presents itself per band. The UI reads this rather than
#: re-deriving policy, so the rules live in exactly one place.
BAND_POLICY = {
    RiskBand.LOW:      {"primary": "PROCEED", "confirm": "none",  "headline": "No significant risk signals found"},
    RiskBand.MEDIUM:   {"primary": "NONE",    "confirm": "none",  "headline": "Some risk signals found"},
    RiskBand.HIGH:     {"primary": "BACK",    "confirm": "click", "headline": "High risk — going back is recommended"},
    RiskBand.CRITICAL: {"primary": "BACK",    "confirm": "typed", "headline": "Critical risk — do not continue"},
    RiskBand.UNKNOWN:  {"primary": "BACK",    "confirm": "click", "headline": "Could not assess this link"},
}

#: Reuse a recent scan of the same URL rather than re-fetching on every click.
_REUSE_SECONDS = 300


def _decode(u: str) -> str:
    try:
        padded = u + "=" * (-len(u) % 4)
        return base64.urlsafe_b64decode(padded.encode()).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return u  # a plain URL is accepted too; validation happens downstream


@router.get("")
async def interstitial(
    request: Request, db: DB, u: str = Query(min_length=1, max_length=3000),
    src: str | None = Query(default=None, max_length=32),
    dev: str | None = Query(default=None, max_length=64),
):
    """Public endpoint: scans (or reuses a fresh scan) and returns the decision payload.

    ``src``/``dev`` are optional client-provenance hints (e.g. the browser extension
    identifying itself and its device label) — audited only, never trusted for anything else.
    """
    url = _decode(u)
    from app.core.security import sha256
    from app.services.url_scanner.validator import normalise

    try:
        parsed = normalise(url)
    except ScanRejected as exc:
        await audit.record(
            db, action="gateway.rejected", outcome="denied", actor_label="gateway",
            ip_address=client_ip(request), details={"url": url[:200], "reason": exc.detail},
        )
        await db.commit()
        raise

    recent = await db.scalar(
        select(UrlScan)
        .where(UrlScan.url_hash == sha256(parsed.normalised))
        .order_by(desc(UrlScan.created_at))
    )
    fresh = (
        recent
        and recent.completed_at
        and (datetime.now(timezone.utc) - recent.completed_at).total_seconds() < _REUSE_SECONDS
    )
    scan = recent if fresh else await scan_url(db, url, context="gateway")

    signals = (await db.scalars(
        select(SecuritySignal)
        .where(SecuritySignal.scan_id == scan.id, SecuritySignal.triggered.is_(True))
        .order_by(desc(SecuritySignal.contribution))
        .limit(6)
    )).all()
    detections = (await db.scalars(
        select(ThreatDetection).where(ThreatDetection.scan_id == scan.id)
    )).all()

    await audit.record(
        db, action="gateway.view", actor_label="gateway", target_type="url_scan",
        target_id=scan.id, ip_address=client_ip(request),
        details={
            "domain": scan.domain, "band": scan.risk_band.value, "reused": bool(fresh),
            "source": src, "device_label": dev,
        },
    )
    await db.commit()

    policy = BAND_POLICY[scan.risk_band]
    return {
        "scan_id": str(scan.id),
        "url": scan.url,
        "destination": scan.final_url or scan.normalised_url,
        "domain": scan.domain,
        "risk": {
            "score": scan.risk_score if scan.risk_band is not RiskBand.UNKNOWN else None,
            "band": scan.risk_band.value,
            "confidence": float(scan.confidence),
            "evidence_coverage": float(scan.evidence_coverage),
            "scoring_version": scan.scoring_version,
        },
        "policy": policy,
        "reasons": [
            {"code": s.code, "label": s.label, "contribution": float(s.contribution)} for s in signals
        ],
        "categories": [
            {"category": d.category.value, "severity": d.severity.value, "title": d.title,
             "summary": d.summary}
            for d in detections if not d.is_suppressed
        ],
        "unavailable": list(scan.unavailable or []),
        "anonymiser_note": (
            "Original IP: Not observable" if any("hosting" in x for x in (scan.unavailable or []))
            else None
        ),
        "token": gateway_token(scan.id),
        "reused_scan": bool(fresh),
        "source": src,
        "device_label": dev,
    }


@router.post("/decision")
async def decision(body: GatewayDecision, request: Request, db: DB):
    """Records BACK or PROCEED. Forgery-resistant: the token is bound to the scan."""
    if body.action is GatewayAction.NONE:
        raise Forbidden("A decision must be BACK or PROCEED")
    if not verify_gateway_token(body.scan_id, body.token):
        raise Forbidden("Decision token is invalid or expired")

    scan = await db.get(UrlScan, body.scan_id)
    if scan is None:
        raise NotFound("No scan with that id")

    scan.gateway_action = body.action
    scan.gateway_acted_at = datetime.now(timezone.utc)
    await audit.record(
        db,
        action=f"gateway.{body.action.value.lower()}",
        actor_label="gateway",
        target_type="url_scan",
        target_id=scan.id,
        ip_address=client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={
            "domain": scan.domain, "band": scan.risk_band.value, "score": scan.risk_score,
            "source": body.source, "device_label": body.device_label,
        },
    )
    await db.commit()

    return {
        "ok": True,
        "action": body.action.value,
        # Returned only on PROCEED, and only for the client to navigate itself.
        "destination": (scan.final_url or scan.normalised_url)
        if body.action is GatewayAction.PROCEED else None,
        "message": (
            "Returning to safety." if body.action is GatewayAction.BACK
            else "Proceeding at your own risk. This decision has been logged."
        ),
    }


@router.get("/{scan_id}/explanation")
async def gateway_explanation(
    scan_id: uuid.UUID, request: Request, db: DB,
    token: str = Query(min_length=8, max_length=128),
):
    """A gateway-scoped AI explanation. Deliberately separate from the authenticated
    ``GET /scans/{id}/analysis`` endpoint: this one is reachable by anyone holding a
    valid, time-bound gateway token for *this* scan (the same proof-of-possession the
    BACK/PROCEED decision requires), never by scan id alone, and it returns a sanitised
    subset of the analysis — no internal ids, no tool traces.

    The AI never runs its own checks here. It only interprets the same deterministic
    evidence already shown on the interstitial, through the existing grounding-guarded
    ``analyse()`` pipeline, and degrades to a labelled deterministic fallback exactly as
    the authenticated path does. UNKNOWN-band scans are reported as insufficient evidence,
    never silently upgraded to a reassuring verdict.
    """
    if not verify_gateway_token(scan_id, token):
        raise Forbidden("Decision token is invalid or expired")

    scan = await db.get(UrlScan, scan_id)
    if scan is None:
        raise NotFound("No scan with that id")

    limiter.check(f"gateway_explain:{client_ip(request)}", settings.rate_limit_scan_per_min)

    analysis = await db.scalar(
        select(AIAnalysis)
        .where(AIAnalysis.subject_type == "url_scan", AIAnalysis.subject_id == scan_id)
        .order_by(desc(AIAnalysis.created_at))
    )
    if analysis is None:
        if not settings.llm_available:
            return {
                "status": "unavailable", "explanation": None, "confidence": "high",
                "ai_generated": False,
            }
        from app.agent.runner import analyse

        try:
            analysis = await asyncio.wait_for(analyse(db, "url_scan", scan_id), timeout=_EXPLAIN_TIMEOUT_SECONDS)
            await db.commit()
        except TimeoutError:
            await db.rollback()
            return {
                "status": "pending", "explanation": None, "confidence": "high",
                "ai_generated": False,
            }

    status = (
        "insufficient_evidence" if scan.risk_band is RiskBand.UNKNOWN
        else "fallback" if analysis.is_fallback
        else "ready"
    )
    return {
        "status": status,
        "explanation": analysis.simple_explanation,
        "confidence": analysis.uncertainty_level,
        "ai_generated": not analysis.is_fallback,
        "grounding_passed": analysis.grounding_passed,
    }
