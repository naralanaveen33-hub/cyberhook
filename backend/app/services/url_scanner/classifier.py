"""Deterministic threat classification.

Rules over the scoring ledger, never the LLM. Each rule names the signals that
justified it so the detection is auditable and citable.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.db.enums import RiskBand, Severity, ThreatCategory
from app.services.scoring.engine import ScoreResult


@dataclass(slots=True)
class Detection:
    category: ThreatCategory
    severity: Severity
    confidence: float
    title: str
    summary: str
    signal_codes: list[str]
    detector: str


def _fired(result: ScoreResult) -> dict[str, float]:
    return {s.code: s.strength for s in result.signals if s.triggered}


def classify(result: ScoreResult, features) -> list[Detection]:
    """Returns zero or more detections. Language is hedged by construction."""
    if result.band is RiskBand.UNKNOWN:
        return []

    fired = _fired(result)
    detections: list[Detection] = []
    conf = result.confidence

    def has(*codes: str) -> bool:
        return all(c in fired for c in codes)

    if has("REPUTATION_MALICIOUS"):
        detections.append(Detection(
            ThreatCategory.MALWARE_DISTRIBUTION, Severity.CRITICAL, min(conf, 0.9),
            "URL listed as malicious by a reputation provider",
            "A reputation provider lists this URL as actively malicious. Treat the destination as unsafe.",
            ["REPUTATION_MALICIOUS"], "rule.reputation.malicious_listing",
        ))

    if has("CREDENTIAL_FORM_UNTRUSTED") and (
        has("DOMAIN_AGE_UNDER_30D") or has("BRAND_SIMILARITY_HIGH") or has("TLS_ABSENT")
    ):
        codes = [c for c in ("CREDENTIAL_FORM_UNTRUSTED", "DOMAIN_AGE_UNDER_30D",
                             "BRAND_SIMILARITY_HIGH", "TLS_ABSENT", "EXTERNAL_FORM_POST") if c in fired]
        detections.append(Detection(
            ThreatCategory.PHISHING, Severity.HIGH, min(conf, 0.85),
            "Possible phishing page",
            "The page requests credentials on a domain with no established history. "
            "This pattern is consistent with possible phishing.",
            codes, "rule.phish.credential_form_untrusted_domain",
        ))

    if has("BRAND_SIMILARITY_HIGH") and not has("REPUTATION_MALICIOUS"):
        detections.append(Detection(
            ThreatCategory.TYPOSQUAT, Severity.MEDIUM, min(conf, 0.75),
            f"Domain resembles {features.brand_target or 'a known brand'}",
            "The registered domain is lexically close to a widely impersonated brand domain, "
            "which is consistent with a suspected look-alike registration.",
            ["BRAND_SIMILARITY_HIGH"] + (["HOMOGRAPH_SUSPECTED"] if has("HOMOGRAPH_SUSPECTED") else []),
            "rule.typosquat.brand_proximity",
        ))

    if has("DOMAIN_AGE_UNDER_30D") and result.score >= 40:
        detections.append(Detection(
            ThreatCategory.NEWLY_REGISTERED, Severity.MEDIUM, min(conf, 0.8),
            "Recently registered domain",
            "The domain was registered very recently. Newly registered domains are "
            "disproportionately used for short-lived campaigns.",
            ["DOMAIN_AGE_UNDER_30D"], "rule.domain.newly_registered",
        ))

    if has("SHORTENER_INVOLVED") or fired.get("CROSS_DOMAIN_REDIRECT", 0) >= 0.5 or has("HTTPS_DOWNGRADE"):
        codes = [c for c in ("SHORTENER_INVOLVED", "CROSS_DOMAIN_REDIRECT",
                             "HTTPS_DOWNGRADE", "EXCESSIVE_REDIRECTS") if c in fired]
        detections.append(Detection(
            ThreatCategory.SUSPICIOUS_REDIRECT, Severity.MEDIUM, min(conf, 0.7),
            "Suspicious redirect chain",
            "The link conceals its destination behind redirects. The final destination "
            "differs from the address presented to the user.",
            codes, "rule.redirect.obfuscated_chain",
        ))

    if has("DOWNLOAD_OFFERED"):
        detections.append(Detection(
            ThreatCategory.MALWARE_DISTRIBUTION, Severity.HIGH, min(conf, 0.6),
            "URL serves a file download",
            "The URL returns a downloadable file rather than a page. CyberSentinel did not "
            "fetch or execute the file; the classification is based on response headers only.",
            ["DOWNLOAD_OFFERED"], "rule.content.download_offered",
        ))

    if has("ANONYMISED_HOSTING"):
        detections.append(Detection(
            ThreatCategory.ANONYMISED_INFRA, Severity.LOW, min(conf, 0.6),
            "Hosted on anonymising infrastructure",
            "The destination is hosted on infrastructure associated with anonymising services. "
            "Original IP: Not observable. This describes the hosting only and says nothing "
            "about who operates or visits the site.",
            ["ANONYMISED_HOSTING"], "rule.hosting.anonymised_infrastructure",
        ))

    if not detections and result.band in (RiskBand.HIGH, RiskBand.CRITICAL):
        detections.append(Detection(
            ThreatCategory.UNCLASSIFIED, Severity.HIGH, min(conf, 0.5),
            "Elevated risk without a matching category",
            "Multiple risk signals fired but no single classification rule matched. "
            "Review the signal ledger for detail.",
            [s.code for s in result.triggered[:5]], "rule.fallback.elevated_unclassified",
        ))

    return detections
