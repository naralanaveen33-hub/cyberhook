"""The link gateway: interstitial data + the audited BACK/PROCEED decision.

The server never navigates on the user's behalf. PROCEED returns the destination
URL to the client, which performs the navigation itself, and the decision is
written to the audit log either way.
"""
from __future__ import annotations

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
from app.db.enums import GatewayAction, RiskBand, ScanStatus
from app.db.models import SecuritySignal, ThreatDetection, UrlScan
from app.schemas.scan import GatewayDecision, ScanResult
from app.services import audit
from app.services.explain import explain_scan
from app.services.url_scanner.orchestrator import scan_url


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
    if not u:
        return ""
    if u.startswith("http://") or u.startswith("https://"):
        return u
    import urllib.parse
    unquoted = urllib.parse.unquote(u)
    if unquoted.startswith("http://") or unquoted.startswith("https://"):
        return unquoted
    try:
        padded = u + "=" * (-len(u) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode()).decode("utf-8")
        if decoded.startswith("http://") or decoded.startswith("https://"):
            return decoded
    except Exception:
        pass
    try:
        padded = u + "=" * (-len(u) % 4)
        decoded = base64.b64decode(padded.encode()).decode("utf-8")
        if decoded.startswith("http://") or decoded.startswith("https://"):
            return decoded
    except Exception:
        pass
    return unquoted


#: Rejections that describe "we could not safely look at this", as opposed to
#: "this is not a navigable web link at all". The former is a legitimate UNKNOWN
#: the user may knowingly accept; the latter stays a hard refusal.
_UNSCANNABLE_CODES = {
    "BLOCKED_TARGET",   # private / reserved / loopback / CGNAT address
    "BAD_HOSTNAME",     # single-label hosts: "localhost", intranet names
    "DNS_FAILURE",
    "DNS_EMPTY",
}


#: What to tell the user, in their terms. The raw validator message is written
#: for an operator reading logs, not for someone deciding whether to click.
_UNSCANNABLE_REASON = {
    "BAD_HOSTNAME": (
        "This is a local or intranet address (it has no public domain name), so "
        "CyberSentinel's scanner cannot reach it to check it."
    ),
    "BLOCKED_TARGET": (
        "The destination resolves to a private or reserved address. CyberSentinel "
        "never connects to addresses inside a private network, so it cannot check "
        "this one."
    ),
    "DNS_FAILURE": (
        "The destination's name could not be resolved, so there was nothing for "
        "CyberSentinel to check."
    ),
    "DNS_EMPTY": (
        "The destination's name resolved to no addresses, so there was nothing "
        "for CyberSentinel to check."
    ),
}


def _web_parts(raw: str):
    """Best-effort parse for a URL the normaliser refused.

    Only http(s) links with a host are eligible for a user override — the point
    is a destination the *browser* can legitimately reach but the *scanner* may
    not touch. Anything else stays a hard refusal.
    """
    from urllib.parse import urlsplit

    candidate = raw.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parts = urlsplit(candidate)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return parts, candidate


def _can_offer_choice(exc: ScanRejected, raw: str) -> bool:
    return _rejection_code(exc) in _UNSCANNABLE_CODES and _web_parts(raw) is not None


def _rejection_code(exc: ScanRejected) -> str | None:
    for err in getattr(exc, "errors", None) or []:
        if err.get("code"):
            return err["code"]
    return None


async def _unscannable_scan(db, raw: str, exc: ScanRejected, parsed=None) -> UrlScan:
    """Record an honest UNKNOWN for a destination the scanner must not fetch.

    Nothing is requested from the host: the guard refuses before any row is
    written and before any socket is opened, so this row is built purely from the
    URL string. UNKNOWN is not a verdict of malice — the score stays NULL rather
    than being inflated — it records only that no evidence could be gathered.
    Creating the row is what gives the checkpoint a scan id and decision token,
    so the user can make an audited choice instead of facing a dead end.
    """
    from app.core.security import sha256

    if parsed is not None:
        normalised, scheme, host = parsed.normalised, parsed.scheme, parsed.host
    else:
        parts, candidate = _web_parts(raw)
        normalised, scheme, host = candidate, parts.scheme, parts.hostname

    now = datetime.now(timezone.utc)
    scan = UrlScan(
        id=uuid.uuid4(),
        url=raw[:2048],
        url_hash=sha256(normalised),
        normalised_url=normalised,
        scheme=scheme,
        domain=host,
        status=ScanStatus.BLOCKED,
        risk_score=None,
        risk_band=RiskBand.UNKNOWN,
        confidence=0,
        evidence_coverage=0,
        error_code=_rejection_code(exc) or "UNSCANNABLE",
        error_detail=_UNSCANNABLE_REASON.get(_rejection_code(exc), exc.detail),
        unavailable=["scan.not_permitted"],
        requested_at=now,
        completed_at=now,
    )
    db.add(scan)
    await db.flush()
    return scan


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

    parsed = None
    scan = None
    try:
        parsed = normalise(url)
    except ScanRejected as exc:
        if not _can_offer_choice(exc, url):
            await audit.record(
                db, action="gateway.rejected", outcome="denied", actor_label="gateway",
                ip_address=client_ip(request), details={"url": url[:200], "reason": exc.detail},
            )
            await db.commit()
            raise
        # Navigable by the browser, off-limits to the scanner: report UNKNOWN and
        # let the user decide, rather than refusing with no way forward.
        scan = await _unscannable_scan(db, url, exc)

    recent = None if scan is not None else await db.scalar(
        select(UrlScan)
        .where(UrlScan.url_hash == sha256(parsed.normalised))
        .order_by(desc(UrlScan.created_at))
    )
    fresh = (
        recent
        and recent.completed_at
        and (datetime.now(timezone.utc) - recent.completed_at).total_seconds() < _REUSE_SECONDS
    )
    if scan is None:
        if fresh:
            scan = recent
        else:
            try:
                scan = await scan_url(db, url, context="gateway")
            except ScanRejected as exc:
                if not _can_offer_choice(exc, url):
                    raise
                scan = await _unscannable_scan(db, url, exc, parsed)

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
        "unscannable_reason": scan.error_detail if scan.status is ScanStatus.BLOCKED else None,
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
    """Dataset-backed explanation for the checkpoint. No model is involved.

    Reachable by anyone holding a valid, time-bound gateway token for *this* scan
    (the same proof-of-possession the BACK/PROCEED decision requires), never by
    scan id alone. It returns only editorial text keyed to signals that actually
    fired on this scan, so nothing here can reference evidence the scan did not
    produce. UNKNOWN-band scans are reported as insufficient evidence rather than
    softened into a reassuring verdict.
    """
    if not verify_gateway_token(scan_id, token):
        raise Forbidden("Decision token is invalid or expired")

    scan = await db.get(UrlScan, scan_id)
    if scan is None:
        raise NotFound("No scan with that id")

    limiter.check(f"gateway_explain:{client_ip(request)}", settings.rate_limit_scan_per_min)

    fired = (await db.scalars(
        select(SecuritySignal)
        .where(SecuritySignal.scan_id == scan_id, SecuritySignal.triggered.is_(True))
        .order_by(desc(SecuritySignal.contribution))
    )).all()
    detections = (await db.scalars(
        select(ThreatDetection)
        .where(ThreatDetection.scan_id == scan_id, ThreatDetection.is_suppressed.is_(False))
    )).all()

    return explain_scan(
        band=scan.risk_band,
        fired_codes=[s.code for s in fired],
        detection_categories=[d.category.value for d in detections],
        coverage=float(scan.evidence_coverage or 0),
        unavailable=list(scan.unavailable or []),
    )
