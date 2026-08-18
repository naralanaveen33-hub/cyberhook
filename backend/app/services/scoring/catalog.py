"""Signal catalogue: the complete, versioned definition of what is scored.

A signal is a pure function over extracted features. It returns a strength in
[0, 1] plus the observed and threshold values that justify it. Nothing here
knows about HTTP, the database, or the LLM.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.db.enums import SignalKind

SCORING_VERSION = "v1.0.0"

#: Families that constitute an *observation* of the destination rather than an
#: inference from the URL string. At least one must have produced data before a
#: band may be asserted — see `require_observation` below.
OBSERVATIONAL_KINDS = ["DNS", "TLS", "DOMAIN_AGE", "REPUTATION", "CONTENT", "HOSTING"]

DEFAULT_THRESHOLDS: dict[str, Any] = {
    "bands": {"LOW": [0, 20], "MEDIUM": [21, 50], "HIGH": [51, 75], "CRITICAL": [76, 100]},
    "min_coverage": 0.45,
    #: A weight floor alone is not enough. The lexical and redirect families carry
    #: 131 of the catalogue's 260 points, so a scan whose fetch, DNS, TLS, WHOIS and
    #: reputation lookups ALL failed still clears 0.45 on URL-string heuristics and
    #: would be reported LOW — precisely the "missing evidence reads as safety"
    #: failure the design forbids. Diversity of evidence, not quantity, is the gate.
    "require_observation": OBSERVATIONAL_KINDS,
    "confidence_weights": {"coverage": 0.5, "source_reliability": 0.3, "agreement": 0.2},
}

#: How much a source's word is worth. Direct observation outranks inference.
SOURCE_RELIABILITY = {
    "lexical": 1.0, "redirect": 1.0, "tls": 1.0, "dns": 1.0, "content": 0.9,
    "whois": 0.9, "hosting": 0.7, "urlhaus": 0.8, "reputation": 0.7, "heuristic": 0.5,
    "device": 1.0, "anomaly": 0.9,
}


@dataclass(frozen=True, slots=True)
class Evaluation:
    strength: float
    observed: str | None = None
    threshold: str | None = None
    available: bool = True


@dataclass(frozen=True, slots=True)
class Signal:
    code: str
    kind: SignalKind
    weight: float
    source: str
    label: str
    evaluate: Callable[[Any], Evaluation]

    def render_label(self, ev: Evaluation) -> str:
        try:
            return self.label.format(observed=ev.observed, threshold=ev.threshold)
        except (KeyError, IndexError):
            return self.label


# --- helpers -----------------------------------------------------------------

def graded(value: float | None, hot: float, cold: float) -> float:
    """Linear ramp: `hot` scores 1.0, `cold` scores 0.0, clamped between."""
    if value is None:
        return 0.0
    if hot == cold:
        return 1.0 if value == hot else 0.0
    return max(0.0, min(1.0, (cold - value) / (cold - hot)))


def rising(value: float | None, cold: float, hot: float) -> float:
    """Linear ramp for metrics where *more* is worse."""
    if value is None:
        return 0.0
    if hot == cold:
        return 1.0 if value >= hot else 0.0
    return max(0.0, min(1.0, (value - cold) / (hot - cold)))


UNAVAILABLE = Evaluation(0.0, available=False)


def _fmt(value: Any) -> str | None:
    return None if value is None else str(value)


# --- URL signal catalogue -----------------------------------------------------

def _domain_age(f) -> Evaluation:
    if f.domain_age_days is None:
        return UNAVAILABLE  # missing WHOIS is not evidence of an old domain
    return Evaluation(graded(f.domain_age_days, 0, 30), _fmt(f.domain_age_days), "30")


def _brand_similarity(f) -> Evaluation:
    if f.brand_similarity is None:
        return UNAVAILABLE
    return Evaluation(rising(f.brand_similarity, 0.85, 1.0), _fmt(f.brand_similarity), "0.85")


def _credential_form(f) -> Evaluation:
    if f.content_has_password_field is None:
        return UNAVAILABLE
    if not f.content_has_password_field:
        return Evaluation(0.0, "false", "true")
    untrusted = (f.domain_age_days is not None and f.domain_age_days < 180) or f.suspicious_tld
    return Evaluation(1.0 if untrusted else 0.35, "true", "true")


def _tls_absent(f) -> Evaluation:
    if f.tls_valid is None:
        return UNAVAILABLE
    if f.tls_valid:
        return Evaluation(0.0, "true", "true")
    asks_for_input = bool(f.content_has_password_field) or bool(f.suspicious_keywords)
    return Evaluation(1.0 if asks_for_input else 0.6, "false", "true")


def _reputation(verdict: str):
    def _inner(f) -> Evaluation:
        consensus = (f.reputation or {}).get("consensus")
        if not consensus or consensus.get("responding", 0) == 0:
            return UNAVAILABLE
        hit = consensus.get("verdict") == verdict
        return Evaluation(1.0 if hit else 0.0, consensus.get("verdict"), verdict)

    return _inner


def _keywords(f) -> Evaluation:
    return Evaluation(rising(len(f.suspicious_keywords), 0, 3), _fmt(len(f.suspicious_keywords)), "3")


def _suspicious_tld(f) -> Evaluation:
    if f.tld is None:
        return UNAVAILABLE
    return Evaluation(f.suspicious_tld_strength, f.tld, "known-abused TLD")


URL_SIGNALS: tuple[Signal, ...] = (
    Signal("DOMAIN_AGE_UNDER_30D", SignalKind.DOMAIN_AGE, 20.0, "whois",
           "Domain registered {observed} days ago (threshold {threshold})", _domain_age),
    Signal("BRAND_SIMILARITY_HIGH", SignalKind.LEXICAL, 18.0, "lexical",
           "Domain resembles a known brand (similarity {observed}, threshold {threshold})",
           _brand_similarity),
    Signal("CREDENTIAL_FORM_UNTRUSTED", SignalKind.CONTENT, 18.0, "content",
           "Password field served from a domain with no established history", _credential_form),
    Signal("REPUTATION_MALICIOUS", SignalKind.REPUTATION, 25.0, "urlhaus",
           "A reputation provider classifies this URL as malicious", _reputation("malicious")),
    Signal("REPUTATION_SUSPICIOUS", SignalKind.REPUTATION, 12.0, "urlhaus",
           "A reputation provider classifies this URL as suspicious", _reputation("suspicious")),
    Signal("HOMOGRAPH_SUSPECTED", SignalKind.LEXICAL, 16.0, "lexical",
           "Hostname mixes scripts or uses punycode, consistent with a look-alike domain",
           lambda f: Evaluation(1.0 if f.homograph_suspected else 0.0,
                                str(f.homograph_suspected).lower(), "false")),
    Signal("TLS_ABSENT", SignalKind.TLS, 15.0, "tls",
           "No valid TLS on a page that solicits input", _tls_absent),
    Signal("IP_LITERAL_HOST", SignalKind.LEXICAL, 12.0, "lexical",
           "URL addresses a raw IP instead of a domain name",
           lambda f: Evaluation(1.0 if f.has_ip_literal else 0.0,
                                str(f.has_ip_literal).lower(), "false")),
    Signal("HTTPS_DOWNGRADE", SignalKind.REDIRECT, 10.0, "redirect",
           "Redirect chain downgrades from HTTPS to HTTP",
           lambda f: Evaluation(1.0 if f.https_downgrade else 0.0,
                                str(f.https_downgrade).lower(), "false")),
    Signal("EXCESSIVE_REDIRECTS", SignalKind.REDIRECT, 10.0, "redirect",
           "{observed} redirect hops (threshold {threshold})",
           lambda f: Evaluation(rising(f.redirect_count, 1, 5), _fmt(f.redirect_count), "5")),
    Signal("TLS_SELF_SIGNED", SignalKind.TLS, 10.0, "tls",
           "Certificate is self-signed",
           lambda f: UNAVAILABLE if f.tls_self_signed is None
           else Evaluation(1.0 if f.tls_self_signed else 0.0,
                           str(f.tls_self_signed).lower(), "false")),
    Signal("AT_SYMBOL_IN_URL", SignalKind.LEXICAL, 8.0, "lexical",
           "URL embeds credentials or an '@' obfuscation before the host",
           lambda f: Evaluation(1.0 if f.has_at_symbol else 0.0,
                                str(f.has_at_symbol).lower(), "false")),
    Signal("CROSS_DOMAIN_REDIRECT", SignalKind.REDIRECT, 8.0, "redirect",
           "{observed} cross-domain redirect hop(s)",
           lambda f: Evaluation(rising(f.cross_domain_hops, 0, 2),
                                _fmt(f.cross_domain_hops), "1")),
    Signal("SUSPICIOUS_TLD", SignalKind.LEXICAL, 8.0, "lexical",
           "Top-level domain '{observed}' is frequently abused", _suspicious_tld),
    Signal("SUSPICIOUS_KEYWORDS", SignalKind.LEXICAL, 7.0, "lexical",
           "{observed} credential-themed keyword(s) in the URL (threshold {threshold})", _keywords),
    Signal("EXTERNAL_FORM_POST", SignalKind.CONTENT, 7.0, "content",
           "A form on the page posts to a different domain",
           lambda f: UNAVAILABLE if f.content_form_external_post is None
           else Evaluation(1.0 if f.content_form_external_post else 0.0,
                           str(f.content_form_external_post).lower(), "false")),
    Signal("HIGH_ENTROPY_HOST", SignalKind.LEXICAL, 6.0, "lexical",
           "Hostname entropy {observed} (threshold {threshold}) suggests generated naming",
           lambda f: Evaluation(rising(f.entropy, 3.5, 5.0), _fmt(f.entropy), "3.5")),
    Signal("TLS_RECENTLY_ISSUED", SignalKind.TLS, 6.0, "tls",
           "Certificate issued {observed} days ago (threshold {threshold})",
           lambda f: UNAVAILABLE if f.tls_age_days is None
           else Evaluation(graded(f.tls_age_days, 0, 7), _fmt(f.tls_age_days), "7")),
    Signal("ANONYMISED_HOSTING", SignalKind.HOSTING, 6.0, "hosting",
           "Hosted on anonymising infrastructure ({observed}) — infrastructure only, not identity",
           lambda f: UNAVAILABLE if f.asn_org is None
           else Evaluation(1.0 if f.is_known_anonymiser else 0.0, f.asn_org, "known anonymiser")),
    Signal("EXCESSIVE_SUBDOMAINS", SignalKind.LEXICAL, 5.0, "lexical",
           "{observed} subdomain labels (threshold {threshold})",
           lambda f: Evaluation(rising(f.subdomain_count, 3, 6), _fmt(f.subdomain_count), "3")),
    Signal("SHORTENER_INVOLVED", SignalKind.REDIRECT, 5.0, "redirect",
           "A URL shortener appears in the chain, concealing the destination",
           lambda f: Evaluation(1.0 if f.shortener_involved else 0.0,
                                str(f.shortener_involved).lower(), "false")),
    # Kind is LEXICAL, not HOSTING: this is a substring match on the hostname, not
    # an observation of the host. Misfiling it let a fetch-failed scan claim it had
    # hosting evidence and slip past the observation gate.
    Signal("FREE_HOSTING", SignalKind.LEXICAL, 5.0, "lexical",
           "Hosted on a free subdomain provider",
           lambda f: Evaluation(1.0 if f.free_hosting else 0.0,
                                str(f.free_hosting).lower(), "false")),
    Signal("NO_MX_RECORD", SignalKind.DNS, 4.0, "dns",
           "Domain publishes no MX record",
           lambda f: UNAVAILABLE if f.dns_mx_present is None
           else Evaluation(1.0 if not f.dns_mx_present else 0.0,
                           str(f.dns_mx_present).lower(), "true")),
    Signal("URL_EXCESSIVE_LENGTH", SignalKind.LEXICAL, 4.0, "lexical",
           "URL is {observed} characters (threshold {threshold})",
           lambda f: Evaluation(rising(f.url_length, 75, 200), _fmt(f.url_length), "75")),
    Signal("LOW_TTL", SignalKind.DNS, 3.0, "dns",
           "DNS TTL of {observed}s (threshold {threshold}s) allows rapid infrastructure rotation",
           lambda f: UNAVAILABLE if f.dns_ttl is None
           else Evaluation(graded(f.dns_ttl, 60, 300), _fmt(f.dns_ttl), "300")),
    Signal("WHOIS_PRIVACY", SignalKind.DOMAIN_AGE, 3.0, "whois",
           "Registration details are behind a privacy service (weak on its own)",
           lambda f: UNAVAILABLE if f.whois_privacy is None
           else Evaluation(1.0 if f.whois_privacy else 0.0,
                           str(f.whois_privacy).lower(), "false")),
    Signal("DOWNLOAD_OFFERED", SignalKind.CONTENT, 9.0, "content",
           "URL serves a file download rather than a page (not fetched or executed)",
           lambda f: Evaluation(1.0 if f.downloadable else 0.0,
                                str(f.downloadable).lower(), "false")
           if getattr(f, "response_observed", False) else UNAVAILABLE),
)

URL_SIGNALS_BY_CODE = {s.code: s for s in URL_SIGNALS}
TOTAL_URL_WEIGHT = sum(s.weight for s in URL_SIGNALS)


def default_weights() -> dict[str, float]:
    from app.services.scoring.device_catalog import DEVICE_SIGNALS

    return {s.code: s.weight for s in (*URL_SIGNALS, *DEVICE_SIGNALS)}
