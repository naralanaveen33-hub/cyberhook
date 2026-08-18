"""URL scanning endpoints."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Query, Request, status
from sqlalchemy import desc, select
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.deps import DB, CurrentUser, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import NotFound, ScanRejected
from app.core.ratelimit import limiter
from app.core.security import gateway_token
from app.db.enums import RiskBand
from app.db.models import AIAnalysis, SecuritySignal, ThreatDetection, UrlFeature, UrlScan
from app.schemas.common import Page, RiskBlock, decode_cursor, encode_cursor
from app.schemas.scan import (
    DetectionOut, RedirectChainOut, ScanDetail, ScanRequest, ScanResult, ScanSummary, SignalOut,
    ValidateResponse,
)
from app.services import audit
from app.services.url_scanner.orchestrator import scan_url
from app.services.url_scanner.validator import normalise

router = APIRouter(prefix="/scans", tags=["scans"])


def _risk(scan: UrlScan) -> RiskBlock:
    return RiskBlock(
        score=scan.risk_score if scan.risk_band is not RiskBand.UNKNOWN else None,
        band=scan.risk_band,
        confidence=float(scan.confidence),
        evidence_coverage=float(scan.evidence_coverage),
        scoring_version=scan.scoring_version,
    )


def _result(scan: UrlScan, signals=None, detections=None, analysis=None) -> ScanResult:
    top = [
        {"code": s.code, "label": s.label, "contribution": float(s.contribution),
         "observed_value": s.observed_value, "threshold_value": s.threshold_value}
        for s in sorted(signals or [], key=lambda s: float(s.contribution), reverse=True)
        if s.triggered
    ][:6]
    return ScanResult(
        scan_id=scan.id,
        status=scan.status,
        url=scan.url,
        normalised_url=scan.normalised_url,
        final_url=scan.final_url,
        domain=scan.domain,
        registered_domain=scan.registered_domain,
        risk=_risk(scan),
        categories=[
            {"category": d.category.value, "severity": d.severity.value,
             "confidence": float(d.confidence), "title": d.title}
            for d in (detections or []) if not d.is_suppressed
        ],
        top_signals=top,
        unavailable=list(scan.unavailable or []),
        redirect_count=scan.redirect_count,
        http_status=scan.http_status,
        duration_ms=scan.duration_ms,
        error_code=scan.error_code,
        error_detail=scan.error_detail,
        ai_analysis_id=analysis.id if analysis else None,
        ai_status=("ready" if analysis else "pending" if settings.llm_available else "disabled"),
        gateway_token=gateway_token(scan.id),
        created_at=scan.created_at,
    )


@router.post("", response_model=ScanResult, status_code=status.HTTP_201_CREATED)
async def create_scan(
    body: ScanRequest, request: Request, background: BackgroundTasks, user: RequireAnalyst, db: DB
):
    limiter.check(f"scan:{user.id}", settings.rate_limit_scan_per_min)
    try:
        scan = await scan_url(db, body.url, user_id=user.id, context=body.context)
    except ScanRejected as exc:
        await audit.record(
            db, action="scan.rejected", outcome="denied", actor_id=user.id, actor_label=user.email,
            ip_address=client_ip(request), details={"url": body.url[:200], "reason": exc.detail},
        )
        await db.commit()
        raise

    signals = (await db.scalars(select(SecuritySignal).where(SecuritySignal.scan_id == scan.id))).all()
    detections = (await db.scalars(select(ThreatDetection).where(ThreatDetection.scan_id == scan.id))).all()
    await audit.record(
        db, action="scan.create", actor_id=user.id, actor_label=user.email,
        target_type="url_scan", target_id=scan.id, ip_address=client_ip(request),
        details={"domain": scan.domain, "band": scan.risk_band.value, "score": scan.risk_score},
    )
    await db.commit()

    # The deterministic verdict is already returned; the AI explanation is an
    # enrichment that arrives later over the "agent" WebSocket channel.
    if settings.llm_available:
        from app.agent.runner import explain_scan_background

        background.add_task(explain_scan_background, scan.id, user.id)

    return _result(scan, signals, detections)


@router.post("/validate", response_model=ValidateResponse)
async def validate(body: ScanRequest, _: RequireAnalyst):
    """Cheap policy pre-check. Performs no network request."""
    try:
        parsed = normalise(body.url)
    except ScanRejected as exc:
        return ValidateResponse(ok=False, reason=exc.detail)
    warnings = []
    if parsed.scheme == "http":
        warnings.append("Destination is not encrypted (http)")
    if parsed.has_punycode:
        warnings.append("Hostname uses punycode encoding")
    if parsed.homograph_suspected:
        warnings.append("Hostname mixes character scripts")
    if parsed.has_at_symbol:
        warnings.append("URL contains an '@' before the host")
    return ValidateResponse(
        ok=True, normalised_url=parsed.normalised, host=parsed.unicode_host,
        scheme=parsed.scheme, warnings=warnings,
    )


@router.get("", response_model=Page[ScanSummary])
async def list_scans(
    _: RequireViewer,
    db: DB,
    band: RiskBand | None = None,
    domain: str | None = None,
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
):
    stmt = select(UrlScan).order_by(desc(UrlScan.created_at), desc(UrlScan.id))
    if band:
        stmt = stmt.where(UrlScan.risk_band == band)
    if domain:
        stmt = stmt.where(UrlScan.registered_domain == domain.lower())
    if from_:
        stmt = stmt.where(UrlScan.created_at >= from_)
    if to:
        stmt = stmt.where(UrlScan.created_at <= to)
    if (cur := decode_cursor(cursor)) and cur.get("created_at"):
        stmt = stmt.where(UrlScan.created_at < datetime.fromisoformat(cur["created_at"]))

    rows = (await db.scalars(stmt.limit(limit + 1))).all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return Page[ScanSummary](
        items=[ScanSummary.model_validate(r) for r in rows],
        has_more=has_more,
        next_cursor=encode_cursor({"created_at": rows[-1].created_at.isoformat()}) if has_more and rows else None,
    )


@router.get("/recent-domains")
async def recent_domains(_: RequireViewer, db: DB, limit: int = Query(default=10, ge=1, le=50)):
    from sqlalchemy import func

    stmt = (
        select(
            UrlScan.registered_domain,
            func.count().label("scans"),
            func.max(UrlScan.risk_score).label("max_score"),
        )
        .where(UrlScan.registered_domain.is_not(None))
        .group_by(UrlScan.registered_domain)
        .order_by(desc("scans"))
        .limit(limit)
    )
    rows = (await db.execute(stmt)).all()
    return [{"domain": r[0], "scans": r[1], "max_score": r[2]} for r in rows]


async def _get_scan(db, scan_id: uuid.UUID) -> UrlScan:
    scan = await db.get(UrlScan, scan_id)
    if scan is None:
        raise NotFound(f"No scan with id {scan_id}")
    return scan


@router.get("/{scan_id}", response_model=ScanDetail)
async def get_scan(scan_id: uuid.UUID, _: RequireViewer, db: DB):
    scan = await db.scalar(
        select(UrlScan)
        .where(UrlScan.id == scan_id)
        .options(selectinload(UrlScan.signals), selectinload(UrlScan.detections),
                 selectinload(UrlScan.features))
    )
    if scan is None:
        raise NotFound(f"No scan with id {scan_id}")
    analysis = await db.scalar(
        select(AIAnalysis)
        .where(AIAnalysis.subject_type == "url_scan", AIAnalysis.subject_id == scan_id)
        .order_by(desc(AIAnalysis.created_at))
    )
    base = _result(scan, scan.signals, scan.detections, analysis)
    return ScanDetail(
        **base.model_dump(),
        signals=[SignalOut.model_validate(s) for s in
                 sorted(scan.signals, key=lambda s: float(s.contribution), reverse=True)],
        detections=[DetectionOut.model_validate(d) for d in scan.detections],
        features=scan.features.raw_features if scan.features else None,
        redirect_chain=scan.features.redirect_chain if scan.features else [],
    )


@router.get("/{scan_id}/features")
async def get_features(scan_id: uuid.UUID, _: RequireViewer, db: DB):
    row = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan_id))
    if row is None:
        raise NotFound("No extracted features for that scan")
    return row.raw_features


@router.get("/{scan_id}/signals", response_model=list[SignalOut])
async def get_signals(scan_id: uuid.UUID, _: RequireViewer, db: DB):
    await _get_scan(db, scan_id)
    rows = (await db.scalars(
        select(SecuritySignal)
        .where(SecuritySignal.scan_id == scan_id)
        .order_by(desc(SecuritySignal.contribution))
    )).all()
    return [SignalOut.model_validate(r) for r in rows]


@router.get("/{scan_id}/redirects", response_model=RedirectChainOut)
async def get_redirects(scan_id: uuid.UUID, _: RequireViewer, db: DB):
    scan = await _get_scan(db, scan_id)
    features = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan_id))
    hops = features.redirect_chain if features else []
    return RedirectChainOut(
        hops=hops,
        redirect_count=scan.redirect_count,
        limit=settings.scan_max_redirects,
        truncated=bool((features.raw_features or {}).get("redirect_limit_hit")) if features else False,
        cross_domain_hops=sum(1 for h in hops if h.get("cross_domain")),
    )


@router.post("/{scan_id}/rescan", response_model=ScanResult, status_code=status.HTTP_201_CREATED)
async def rescan(scan_id: uuid.UUID, request: Request, user: RequireAnalyst, db: DB):
    previous = await _get_scan(db, scan_id)
    limiter.check(f"scan:{user.id}", settings.rate_limit_scan_per_min)
    scan = await scan_url(db, previous.url, user_id=user.id, context="rescan")
    signals = (await db.scalars(select(SecuritySignal).where(SecuritySignal.scan_id == scan.id))).all()
    detections = (await db.scalars(select(ThreatDetection).where(ThreatDetection.scan_id == scan.id))).all()
    await audit.record(
        db, action="scan.rescan", actor_id=user.id, actor_label=user.email,
        target_type="url_scan", target_id=scan.id, ip_address=client_ip(request),
        details={"previous_scan_id": str(scan_id)},
    )
    await db.commit()
    return _result(scan, signals, detections)


@router.get("/{scan_id}/analysis")
async def get_scan_analysis(scan_id: uuid.UUID, _: RequireViewer, db: DB):
    await _get_scan(db, scan_id)
    row = await db.scalar(
        select(AIAnalysis)
        .where(AIAnalysis.subject_type == "url_scan", AIAnalysis.subject_id == scan_id)
        .order_by(desc(AIAnalysis.created_at))
    )
    if row is None:
        raise NotFound("No AI explanation for this scan yet")
    return {
        "id": str(row.id), "simple_explanation": row.simple_explanation,
        "technical_details": row.technical_details, "evidence_refs": row.evidence_refs,
        "tool_calls": row.tool_calls, "unavailable": row.unavailable,
        "grounding_passed": row.grounding_passed, "is_fallback": row.is_fallback,
        "uncertainty_level": row.uncertainty_level, "model_name": row.model_name,
        "created_at": row.created_at.isoformat(),
    }


@router.post("/{scan_id}/analysis", status_code=status.HTTP_201_CREATED)
async def create_scan_analysis(scan_id: uuid.UUID, user: RequireAnalyst, db: DB):
    """Force (re)generation of the explanation for a scan."""
    await _get_scan(db, scan_id)
    from app.agent.runner import analyse

    analysis = await analyse(db, "url_scan", scan_id, requested_by=user.id)
    await db.commit()
    return {
        "id": str(analysis.id), "simple_explanation": analysis.simple_explanation,
        "technical_details": analysis.technical_details, "evidence_refs": analysis.evidence_refs,
        "grounding_passed": analysis.grounding_passed, "is_fallback": analysis.is_fallback,
        "uncertainty_level": analysis.uncertainty_level, "model_name": analysis.model_name,
    }
