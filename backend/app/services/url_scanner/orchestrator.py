"""Scan orchestration: fetch -> extract -> score -> classify -> persist -> publish."""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ScanRejected
from app.core.security import sha256
from app.db.enums import RiskBand, ScanStatus, Severity, severity_for_band
from app.db.models import ScoringConfig, SecuritySignal, ThreatDetection, UrlFeature, UrlScan
from app.events import Event, EventType, bus
from app.services.scoring.catalog import SCORING_VERSION
from app.services.scoring.engine import ScoreResult, score as run_scoring
from app.services.url_scanner import extractors
from app.services.url_scanner.classifier import classify
from app.services.url_scanner.extractors import Features
from app.services.url_scanner.fetcher import FetchResult, safe_fetch
from app.services.url_scanner.validator import NormalisedUrl, normalise, resolve_and_guard

log = logging.getLogger(__name__)


async def _active_scoring(db: AsyncSession) -> tuple[dict, dict, str]:
    """DB config wins; the catalogue default is the fallback, never a hard failure."""
    cfg = await db.scalar(select(ScoringConfig).where(ScoringConfig.is_active.is_(True)))
    if cfg:
        return cfg.weights or {}, cfg.thresholds or {}, cfg.version
    from app.services.scoring.catalog import DEFAULT_THRESHOLDS

    return {}, DEFAULT_THRESHOLDS, SCORING_VERSION


async def scan_url(
    db: AsyncSession,
    raw_url: str,
    *,
    user_id: uuid.UUID | None = None,
    context: str | None = None,
    correlation_id: uuid.UUID | None = None,
) -> UrlScan:
    started = time.perf_counter()
    parsed: NormalisedUrl = normalise(raw_url)  # raises ScanRejected on policy violation

    # Resolve and guard BEFORE any row is written. A target inside the perimeter is
    # refused outright (422) rather than recorded as a scan that merely failed to
    # fetch — otherwise an internal host would still receive a risk band.
    await asyncio.to_thread(resolve_and_guard, parsed.host)

    scan = UrlScan(
        id=uuid.uuid4(),
        user_id=user_id,
        url=raw_url[:2048],
        url_hash=sha256(parsed.normalised),
        normalised_url=parsed.normalised,
        scheme=parsed.scheme,
        domain=parsed.host,
        status=ScanStatus.RUNNING,
        requested_at=datetime.now(timezone.utc),
        scoring_version=SCORING_VERSION,
    )
    db.add(scan)
    await db.flush()

    features = Features()
    try:
        fetch, _ = await asyncio.gather(safe_fetch(parsed.normalised), asyncio.sleep(0))
    except ScanRejected:
        raise
    except Exception as e:
        log.exception("fetch stage failed", extra={"scan_id": str(scan.id)})
        fetch = FetchResult(final_url=parsed.normalised, status=None, error=type(e).__name__)

    extractors.extract_lexical(parsed, features)
    extractors.extract_redirects(fetch, features)
    extractors.extract_content(fetch, parsed.host, features)

    # Independent extractors run concurrently; each records its own unavailability.
    await asyncio.gather(
        extractors.extract_dns(parsed.host, features),
        extractors.extract_tls(parsed, features),
        extractors.extract_domain_age(features.registered_domain, features),
        extractors.extract_hosting(fetch.resolved_ip, features),
        extractors.extract_reputation(parsed.normalised, parsed.host, features),
        return_exceptions=True,
    )

    weights, thresholds, version = await _active_scoring(db)
    result: ScoreResult = run_scoring(features, weights=weights, thresholds=thresholds, version=version)

    _apply(scan, parsed, fetch, features, result, started)
    _persist_features(db, scan, features, fetch)
    _persist_signals(db, scan, result)
    detections = _persist_detections(db, scan, result, features)
    await db.flush()

    await bus.publish(Event(
        EventType.URL_SCANNED,
        {
            "scan_id": str(scan.id),
            "url_hash": scan.url_hash,
            "domain": scan.domain,
            "registered_domain": scan.registered_domain,
            "score": scan.risk_score if scan.risk_band is not RiskBand.UNKNOWN else None,
            "band": scan.risk_band.value,
            "confidence": float(scan.confidence),
            "user_id": str(user_id) if user_id else None,
            "context": context,
            "occurred_at": scan.completed_at.isoformat() if scan.completed_at else None,
        },
        correlation_id=correlation_id,
    ))

    for detection, model in detections:
        await bus.publish(Event(
            EventType.THREAT_DETECTED,
            {
                "detection_id": str(model.id),
                "scan_id": str(scan.id),
                "domain": scan.domain,
                "category": detection.category.value,
                "severity": detection.severity.value,
                "confidence": detection.confidence,
                "title": detection.title,
                "occurred_at": model.detected_at.isoformat(),
            },
            correlation_id=correlation_id,
        ))

    return scan


def _apply(scan, parsed, fetch, features, result, started) -> None:
    scan.registered_domain = features.registered_domain
    scan.tld = features.tld
    scan.resolved_ip = fetch.resolved_ip
    scan.final_url = fetch.final_url
    scan.redirect_count = fetch.redirect_count
    scan.http_status = fetch.status
    scan.risk_score = result.score
    scan.raw_score = result.raw_score
    scan.risk_band = result.band
    scan.confidence = result.confidence
    scan.evidence_coverage = result.evidence_coverage
    scan.scoring_version = result.scoring_version
    scan.unavailable = features.unavailable
    scan.error_code = "FETCH_FAILED" if fetch.error else None
    scan.error_detail = fetch.error
    scan.duration_ms = int((time.perf_counter() - started) * 1000)
    scan.completed_at = datetime.now(timezone.utc)
    # A failed fetch is still a completed scan: lexical evidence stands, and the
    # coverage floor decides whether a band may be asserted at all.
    scan.status = ScanStatus.COMPLETED


def _persist_features(db, scan, features: Features, fetch: FetchResult) -> None:
    data = features.to_dict()
    db.add(UrlFeature(
        id=uuid.uuid4(),
        scan_id=scan.id,
        url_length=data["url_length"],
        host_length=data["host_length"],
        path_depth=data["path_depth"],
        query_param_count=data["query_param_count"],
        subdomain_count=data["subdomain_count"],
        digit_ratio=data["digit_ratio"],
        entropy=data["entropy"],
        hyphen_count=data["hyphen_count"],
        has_ip_literal=data["has_ip_literal"],
        has_punycode=data["has_punycode"],
        homograph_suspected=data["homograph_suspected"],
        has_at_symbol=data["has_at_symbol"],
        suspicious_keywords=data["suspicious_keywords"],
        suspicious_tld=data["suspicious_tld"],
        brand_similarity=data["brand_similarity"],
        brand_target=data["brand_target"],
        domain_age_days=data["domain_age_days"],
        whois_registrar=data["whois_registrar"],
        whois_privacy=data["whois_privacy"],
        dns_a_count=data["dns_a_count"],
        dns_mx_present=data["dns_mx_present"],
        dns_ttl=data["dns_ttl"],
        tls_valid=data["tls_valid"],
        tls_issuer=data["tls_issuer"],
        tls_age_days=data["tls_age_days"],
        tls_expires_in_days=data["tls_expires_in_days"],
        tls_self_signed=data["tls_self_signed"],
        asn=data["asn"],
        asn_org=data["asn_org"],
        hosting_country=data["hosting_country"],
        is_known_anonymiser=data["is_known_anonymiser"],
        content_has_password_field=data["content_has_password_field"],
        content_form_external_post=data["content_form_external_post"],
        reputation=data["reputation"],
        redirect_chain=[h.to_dict() for h in fetch.hops],
        raw_features=data,
        extracted_at=datetime.now(timezone.utc),
    ))


def _persist_signals(db, scan, result: ScoreResult) -> None:
    now = datetime.now(timezone.utc)
    for s in result.signals:
        db.add(SecuritySignal(
            id=uuid.uuid4(),
            scan_id=scan.id,
            kind=s.kind,
            code=s.code,
            label=s.label,
            triggered=s.triggered,
            strength=s.strength,
            observed_value=s.observed_value,
            threshold_value=s.threshold_value,
            weight=s.weight,
            contribution=s.contribution,
            data_available=s.data_available,
            source=s.source,
            scoring_version=result.scoring_version,
            created_at=now,
        ))


def _persist_detections(db, scan, result: ScoreResult, features) -> list[tuple]:
    now = datetime.now(timezone.utc)
    out = []
    for det in classify(result, features):
        model = ThreatDetection(
            id=uuid.uuid4(),
            scan_id=scan.id,
            category=det.category,
            severity=det.severity,
            confidence=round(det.confidence, 3),
            title=det.title,
            summary=det.summary,
            signal_codes=det.signal_codes,
            detector=det.detector,
            detected_at=now,
            created_at=now,
        )
        db.add(model)
        out.append((det, model))
    return out


def band_severity(band: RiskBand) -> Severity:
    return severity_for_band(band)
