"""url_analyzer, domain_info, reputation, redirect_analyzer.

None of these fetch anything: the scan already happened and every fact below is
read back out of Postgres.
"""
from __future__ import annotations

import uuid

from sqlalchemy import desc, select

from app.agent.tools.base import envelope, failure, ref, tool
from app.db.enums import RiskBand
from app.db.models import SecuritySignal, ThreatDetection, UrlFeature, UrlScan

_SCAN_SCHEMA = {
    "type": "object",
    "properties": {"scan_id": {"type": "string", "description": "UUID of a stored scan"}},
    "required": ["scan_id"],
}


async def _load(db, scan_id: str) -> UrlScan | None:
    try:
        return await db.get(UrlScan, uuid.UUID(scan_id))
    except (ValueError, AttributeError):
        return None


@tool("url_analyzer",
      "Return a stored URL scan: its risk block, extracted features and the complete "
      "scoring ledger. Does not perform a new scan.",
      _SCAN_SCHEMA)
async def url_analyzer(db, scan_id: str) -> dict:
    scan = await _load(db, scan_id)
    if scan is None:
        return failure("url_analyzer", "NOT_FOUND", f"No scan with id {scan_id}")

    signals = (await db.scalars(
        select(SecuritySignal).where(SecuritySignal.scan_id == scan.id)
        .order_by(desc(SecuritySignal.contribution))
    )).all()
    detections = (await db.scalars(
        select(ThreatDetection).where(ThreatDetection.scan_id == scan.id)
    )).all()
    features = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan.id))

    refs = [ref("url_scan", scan.id)]
    refs += [ref("security_signal", s.id, s.code) for s in signals if s.triggered]
    refs += [ref("threat_detection", d.id, d.category.value) for d in detections]

    return envelope(
        "url_analyzer",
        {
            "scan": {
                "id": str(scan.id), "url": scan.url, "domain": scan.domain,
                "registered_domain": scan.registered_domain, "final_url": scan.final_url,
                "http_status": scan.http_status, "status": scan.status.value,
                "scanned_at": scan.created_at.isoformat(),
            },
            "risk": {
                "score": scan.risk_score if scan.risk_band is not RiskBand.UNKNOWN else None,
                "band": scan.risk_band.value,
                "confidence": float(scan.confidence),
                "evidence_coverage": float(scan.evidence_coverage),
                "scoring_version": scan.scoring_version,
            },
            "features": (features.raw_features if features else {}),
            "signals": [
                {
                    "id": str(s.id), "code": s.code, "kind": s.kind.value, "label": s.label,
                    "triggered": s.triggered, "observed_value": s.observed_value,
                    "threshold_value": s.threshold_value, "weight": float(s.weight),
                    "contribution": float(s.contribution), "data_available": s.data_available,
                    "source": s.source,
                }
                for s in signals
            ],
            "detections": [
                {
                    "id": str(d.id), "category": d.category.value, "severity": d.severity.value,
                    "confidence": float(d.confidence), "title": d.title, "summary": d.summary,
                    "detector": d.detector, "signal_codes": list(d.signal_codes or []),
                }
                for d in detections
            ],
        },
        evidence_refs=refs,
        coverage=float(scan.evidence_coverage),
        unavailable=list(scan.unavailable or []),
    )


@tool("domain_info",
      "Return stored registration, DNS, TLS and hosting facts for the domain of a scan. "
      "A null age_days means WHOIS was unavailable — it does NOT mean the domain is old.",
      _SCAN_SCHEMA)
async def domain_info(db, scan_id: str) -> dict:
    scan = await _load(db, scan_id)
    if scan is None:
        return failure("domain_info", "NOT_FOUND", f"No scan with id {scan_id}")
    f = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan.id))
    if f is None:
        return failure("domain_info", "NO_FEATURES", "No extracted features stored for that scan")

    unavailable = [u for u in (scan.unavailable or []) if u.startswith(("whois", "dns", "tls", "hosting"))]
    return envelope(
        "domain_info",
        {
            "registered_domain": scan.registered_domain,
            "tld": scan.tld,
            "age_days": f.domain_age_days,
            "registrar": f.whois_registrar,
            "whois_privacy": f.whois_privacy,
            "dns": {"a_count": f.dns_a_count, "mx_present": f.dns_mx_present, "ttl": f.dns_ttl,
                    "resolved_ip": str(scan.resolved_ip) if scan.resolved_ip else None},
            "tls": {"valid": f.tls_valid, "issuer": f.tls_issuer, "self_signed": f.tls_self_signed,
                    "age_days": f.tls_age_days, "expires_in_days": f.tls_expires_in_days},
            "hosting": {"asn": f.asn, "asn_org": f.asn_org, "country": f.hosting_country},
            "is_known_anonymiser": f.is_known_anonymiser,
            "identity_note": (
                "Original IP: Not observable. Anonymising infrastructure is described here as "
                "infrastructure only; it says nothing about any individual."
                if f.is_known_anonymiser else None
            ),
        },
        evidence_refs=[ref("url_scan", scan.id), ref("url_feature", f.id)],
        coverage=float(scan.evidence_coverage),
        unavailable=unavailable,
    )


@tool("reputation",
      "Return stored third-party reputation verdicts for a scan, per provider plus consensus. "
      "One provider agreeing is one provider agreeing — not confirmation.",
      _SCAN_SCHEMA)
async def reputation(db, scan_id: str) -> dict:
    scan = await _load(db, scan_id)
    if scan is None:
        return failure("reputation", "NOT_FOUND", f"No scan with id {scan_id}")
    f = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan.id))
    data = (f.reputation if f else {}) or {}
    consensus = data.get("consensus", {})
    responding = consensus.get("responding", 0)
    return envelope(
        "reputation",
        {"indicator": scan.registered_domain or scan.domain, "indicator_type": "domain", **data},
        evidence_refs=[ref("url_scan", scan.id)],
        coverage=1.0 if responding else 0.0,
        unavailable=[u for u in (scan.unavailable or []) if u.startswith("reputation")],
    )


@tool("redirect_analyzer",
      "Return the stored redirect chain for a scan, hop by hop, with cross-domain and "
      "HTTPS-downgrade flags.",
      _SCAN_SCHEMA)
async def redirect_analyzer(db, scan_id: str) -> dict:
    scan = await _load(db, scan_id)
    if scan is None:
        return failure("redirect_analyzer", "NOT_FOUND", f"No scan with id {scan_id}")
    f = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan.id))
    hops = (f.redirect_chain if f else []) or []
    raw = (f.raw_features if f else {}) or {}
    return envelope(
        "redirect_analyzer",
        {
            "hops": hops,
            "redirect_count": scan.redirect_count,
            "limit": raw.get("redirect_limit", 5),
            "truncated": bool(raw.get("redirect_limit_hit")),
            "cross_domain_hops": sum(1 for h in hops if h.get("cross_domain")),
            "shortener_involved": bool(raw.get("shortener_involved")),
            "downgrade_https_to_http": bool(raw.get("https_downgrade")),
            "final_url": scan.final_url,
        },
        evidence_refs=[ref("url_scan", scan.id)],
        coverage=1.0 if hops else 0.0,
    )
