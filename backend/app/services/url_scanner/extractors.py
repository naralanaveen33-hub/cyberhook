"""Feature extraction. Each extractor returns facts and never a verdict.

Extractors are independently fallible by design: a failure records the field as
unavailable, which lowers evidence coverage, rather than inventing a value.
"""
from __future__ import annotations

import asyncio
import logging
import math
import re
import ssl
import socket
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.services.url_scanner.constants import (
    ANONYMISER_HINTS, BRAND_DOMAINS, FREE_HOSTING_HINTS, PHISH_KEYWORDS, SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)
from app.services.url_scanner.fetcher import FetchResult
from app.services.url_scanner.validator import NormalisedUrl

log = logging.getLogger(__name__)


@dataclass
class Features:
    """Flat fact sheet. `unavailable` is load-bearing: it drives coverage."""

    # lexical
    url_length: int = 0
    host_length: int = 0
    path_depth: int = 0
    query_param_count: int = 0
    subdomain_count: int = 0
    digit_ratio: float = 0.0
    entropy: float = 0.0
    hyphen_count: int = 0
    has_ip_literal: bool = False
    has_punycode: bool = False
    homograph_suspected: bool = False
    has_at_symbol: bool = False
    suspicious_keywords: list[str] = field(default_factory=list)
    suspicious_tld: bool = False
    suspicious_tld_strength: float = 0.0
    brand_similarity: float | None = None
    brand_target: str | None = None
    registered_domain: str | None = None
    tld: str | None = None
    free_hosting: bool = False
    # domain
    domain_age_days: int | None = None
    whois_registrar: str | None = None
    whois_privacy: bool | None = None
    # dns
    dns_a_count: int | None = None
    dns_mx_present: bool | None = None
    dns_ttl: int | None = None
    resolved_ips: list[str] = field(default_factory=list)
    # tls
    tls_valid: bool | None = None
    tls_issuer: str | None = None
    tls_age_days: int | None = None
    tls_expires_in_days: int | None = None
    tls_self_signed: bool | None = None
    # hosting
    asn: int | None = None
    asn_org: str | None = None
    hosting_country: str | None = None
    is_known_anonymiser: bool = False
    # redirects
    redirect_count: int = 0
    cross_domain_hops: int = 0
    shortener_involved: bool = False
    https_downgrade: bool = False
    redirect_limit_hit: bool = False
    # content
    content_has_password_field: bool | None = None
    content_form_external_post: bool | None = None
    content_title: str | None = None
    downloadable: bool = False
    #: True only when a response actually came back. Without it, `downloadable=False`
    #: is indistinguishable from "we never got a response", and a failed fetch would
    #: masquerade as a content observation.
    response_observed: bool = False
    # reputation
    reputation: dict = field(default_factory=dict)
    # bookkeeping
    unavailable: list[str] = field(default_factory=list)

    def mark_unavailable(self, *fields: str) -> None:
        for f in fields:
            if f not in self.unavailable:
                self.unavailable.append(f)

    def to_dict(self) -> dict:
        return asdict(self)


# --- lexical -----------------------------------------------------------------

def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _registered_domain(host: str) -> tuple[str | None, str | None, int]:
    """Returns (registered_domain, tld, subdomain_count)."""
    try:
        import tldextract

        ext = tldextract.extract(host)
        if ext.domain and ext.suffix:
            reg = f"{ext.domain}.{ext.suffix}"
            subs = len([p for p in ext.subdomain.split(".") if p])
            return reg, ext.suffix, subs
    except Exception:
        log.debug("tldextract unavailable, falling back to naive split")
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:]), parts[-1], max(0, len(parts) - 2)
    return None, None, 0


def _brand_proximity(registered: str | None) -> tuple[float | None, str | None]:
    """Highest similarity to a known brand domain, excluding an exact match."""
    if not registered:
        return None, None
    if registered in BRAND_DOMAINS:
        return 0.0, None  # it *is* the brand
    best, target = 0.0, None
    stem = registered.split(".")[0]
    for brand in BRAND_DOMAINS:
        brand_stem = brand.split(".")[0]
        ratio = SequenceMatcher(None, stem, brand_stem).ratio()
        # A brand name embedded in a longer label is a stronger tell than pure edit distance.
        if brand_stem in stem and stem != brand_stem:
            ratio = max(ratio, 0.90)
        if ratio > best:
            best, target = ratio, brand
    return round(best, 3), target


def extract_lexical(parsed: NormalisedUrl, features: Features) -> None:
    url = parsed.normalised
    host = parsed.host
    features.url_length = len(url)
    features.host_length = len(host)
    features.path_depth = len([p for p in parsed.path.split("/") if p])
    features.query_param_count = len([q for q in parsed.query.split("&") if q])
    features.digit_ratio = round(sum(c.isdigit() for c in url) / max(len(url), 1), 4)
    features.entropy = round(_entropy(host), 4)
    features.hyphen_count = host.count("-")
    features.has_ip_literal = parsed.is_ip_literal
    features.has_punycode = parsed.has_punycode
    features.homograph_suspected = parsed.homograph_suspected
    features.has_at_symbol = parsed.has_at_symbol

    haystack = f"{host}{parsed.path}{parsed.query}".lower()
    features.suspicious_keywords = sorted(k for k in PHISH_KEYWORDS if k in haystack)

    reg, tld, subs = _registered_domain(host)
    features.registered_domain, features.tld, features.subdomain_count = reg, tld, subs
    if tld:
        strength = SUSPICIOUS_TLDS.get(tld.split(".")[-1], 0.0)
        features.suspicious_tld = strength > 0
        features.suspicious_tld_strength = strength
    features.brand_similarity, features.brand_target = _brand_proximity(reg)
    features.free_hosting = any(h in host for h in FREE_HOSTING_HINTS)


def extract_redirects(fetch: FetchResult, features: Features) -> None:
    features.redirect_count = fetch.redirect_count
    features.cross_domain_hops = sum(1 for h in fetch.hops if h.cross_domain)
    features.shortener_involved = any(
        h.host in URL_SHORTENERS or h.host.endswith(tuple(f".{s}" for s in URL_SHORTENERS))
        for h in fetch.hops
    )
    https_seen = False
    for hop in fetch.hops:
        if hop.tls:
            https_seen = True
        elif https_seen:
            features.https_downgrade = True
    features.redirect_limit_hit = fetch.redirect_limit_hit
    features.downloadable = fetch.downloadable
    features.response_observed = fetch.status is not None


# --- content -----------------------------------------------------------------

_PASSWORD_RE = re.compile(r"""<input[^>]*type\s*=\s*['"]?password['"]?""", re.I)
_FORM_ACTION_RE = re.compile(r"""<form[^>]*action\s*=\s*['"]([^'"]+)['"]""", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.{0,200}?)</title>", re.I | re.S)


def extract_content(fetch: FetchResult, host: str, features: Features) -> None:
    """Static markup inspection only. Nothing is rendered and no script runs."""
    if not fetch.body:
        features.mark_unavailable("content.password_field", "content.form_action")
        return
    body = fetch.body
    features.content_has_password_field = bool(_PASSWORD_RE.search(body))
    actions = _FORM_ACTION_RE.findall(body)
    external = False
    for action in actions:
        if action.startswith(("http://", "https://")):
            action_host = urlsplit(action).hostname or ""
            if action_host and action_host.lower() != host:
                external = True
    features.content_form_external_post = external
    if m := _TITLE_RE.search(body):
        features.content_title = re.sub(r"\s+", " ", m.group(1)).strip()[:200] or None


# --- dns ---------------------------------------------------------------------

async def extract_dns(host: str, features: Features) -> None:
    if features.has_ip_literal:
        features.resolved_ips = [host]
        features.dns_a_count = 1
        features.mark_unavailable("dns.mx", "dns.ttl")
        return
    try:
        import dns.asyncresolver as aresolver
        import dns.resolver

        resolver = aresolver.Resolver()
        resolver.lifetime = 4.0
        try:
            answer = await resolver.resolve(host, "A")
            features.resolved_ips = [r.address for r in answer]
            features.dns_a_count = len(features.resolved_ips)
            features.dns_ttl = int(answer.rrset.ttl) if answer.rrset is not None else None
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            features.dns_a_count = 0
            features.mark_unavailable("dns.a")
        try:
            mx = await resolver.resolve(host, "MX")
            features.dns_mx_present = len(mx) > 0
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            features.dns_mx_present = False
    except Exception as e:
        log.info("dns extraction failed", extra={"host": host, "error": type(e).__name__})
        features.mark_unavailable("dns.a", "dns.mx", "dns.ttl")


# --- tls ---------------------------------------------------------------------

def _tls_probe(host: str, port: int) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we want the cert even when it fails validation
    with socket.create_connection((host, port), timeout=settings.scan_connect_timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    if not cert:
        return None
    return cert


async def extract_tls(parsed: NormalisedUrl, features: Features) -> None:
    if parsed.scheme != "https":
        features.tls_valid = False
        features.mark_unavailable("tls.issuer", "tls.age")
        return
    port = parsed.port or 443
    try:
        cert = await asyncio.to_thread(_tls_probe, parsed.host, port)
    except (ssl.SSLError, OSError, socket.timeout) as e:
        log.info("tls probe failed", extra={"host": parsed.host, "error": type(e).__name__})
        features.tls_valid = False
        features.mark_unavailable("tls.issuer", "tls.age")
        return
    if not cert:
        features.mark_unavailable("tls.issuer", "tls.age")
        return

    issuer = {k: v for part in cert.get("issuer", ()) for k, v in part}
    subject = {k: v for part in cert.get("subject", ()) for k, v in part}
    features.tls_issuer = issuer.get("organizationName") or issuer.get("commonName")
    features.tls_self_signed = bool(issuer) and issuer == subject
    now = datetime.now(timezone.utc)
    for src, dest in (("notBefore", "tls_age_days"), ("notAfter", "tls_expires_in_days")):
        raw = cert.get(src)
        if not raw:
            continue
        try:
            when = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        setattr(features, dest, (now - when).days if src == "notBefore" else (when - now).days)
    features.tls_valid = (
        not features.tls_self_signed
        and (features.tls_expires_in_days is None or features.tls_expires_in_days > 0)
    )


# --- domain age (RDAP over HTTPS; no whois port dependency) -------------------

_RDAP_BOOTSTRAP = "https://rdap.org/domain/{domain}"
_PRIVACY_HINTS = ("privacy", "redacted", "whoisguard", "protection", "proxy", "anonymi")


async def extract_domain_age(registered: str | None, features: Features) -> None:
    if not registered:
        features.mark_unavailable("whois.age", "whois.registrar")
        return
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, trust_env=False) as client:
            resp = await client.get(
                _RDAP_BOOTSTRAP.format(domain=registered), headers={"Accept": "application/rdap+json"}
            )
        if resp.status_code != 200:
            features.mark_unavailable("whois.age", "whois.registrar")
            return
        data = resp.json()
    except (httpx.HTTPError, ValueError) as e:
        log.info("rdap lookup failed", extra={"domain": registered, "error": type(e).__name__})
        features.mark_unavailable("whois.age", "whois.registrar")
        return

    for event in data.get("events", []):
        if event.get("eventAction") == "registration" and (when := event.get("eventDate")):
            try:
                dt = datetime.fromisoformat(when.replace("Z", "+00:00"))
                features.domain_age_days = (datetime.now(timezone.utc) - dt).days
            except ValueError:
                pass
            break
    else:
        features.mark_unavailable("whois.age")

    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for item in entity.get("vcardArray", [[], []])[1]:
                if len(item) >= 4 and item[0] == "fn":
                    features.whois_registrar = str(item[3])[:255]
    if features.whois_registrar is None:
        features.mark_unavailable("whois.registrar")
    features.whois_privacy = any(
        h in (features.whois_registrar or "").lower() for h in _PRIVACY_HINTS
    ) or bool(data.get("secureDNS", {}).get("redacted"))


# --- hosting / ASN ------------------------------------------------------------

async def extract_hosting(ip: str | None, features: Features) -> None:
    """Free, keyless RDAP-style lookup. Absence of data is recorded, not guessed."""
    if not ip:
        features.mark_unavailable("hosting.asn", "hosting.country")
        return
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            resp = await client.get(f"https://rdap.arin.net/registry/ip/{ip}")
        if resp.status_code != 200:
            features.mark_unavailable("hosting.asn", "hosting.country")
            return
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        features.mark_unavailable("hosting.asn", "hosting.country")
        return

    features.hosting_country = (data.get("country") or "")[:2] or None
    org = data.get("name") or ""
    for entity in data.get("entities", []):
        for item in entity.get("vcardArray", [[], []])[1]:
            if len(item) >= 4 and item[0] == "fn":
                org = org or str(item[3])
    features.asn_org = org[:255] or None
    if not features.asn_org:
        features.mark_unavailable("hosting.asn")
    lowered = (features.asn_org or "").lower()
    features.is_known_anonymiser = any(hint in lowered for hint in ANONYMISER_HINTS)


# --- reputation ---------------------------------------------------------------

async def extract_reputation(url: str, host: str, features: Features) -> None:
    """Pluggable providers. Each is independent; one failing never blocks a scan."""
    providers: list[dict] = []
    if settings.urlhaus_enabled:
        providers.append(await _urlhaus(url))
    for name in settings.reputation_providers:
        providers.append({"name": name, "verdict": "unavailable", "score": None,
                          "categories": [], "error": "NOT_CONFIGURED"})

    responding = [p for p in providers if p["verdict"] != "unavailable"]
    agreeing = [p for p in responding if p["verdict"] in ("malicious", "suspicious")]
    features.reputation = {
        "providers": providers,
        "consensus": {
            "verdict": (
                "malicious" if any(p["verdict"] == "malicious" for p in responding)
                else "suspicious" if agreeing
                else "clean" if responding
                else "unavailable"
            ),
            "agreeing": len(agreeing),
            "responding": len(responding),
            "configured": len(providers),
        },
    }
    for provider in providers:
        if provider["verdict"] == "unavailable":
            features.mark_unavailable(f"reputation:{provider['name']}")


async def _urlhaus(url: str) -> dict:
    """URLhaus is a public, keyless malware-URL feed (abuse.ch)."""
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            resp = await client.post(
                "https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}
            )
        payload = resp.json()
    except (httpx.HTTPError, ValueError) as e:
        return {"name": "urlhaus", "verdict": "unavailable", "score": None,
                "categories": [], "error": type(e).__name__}
    status = payload.get("query_status")
    if status == "no_results":
        return {"name": "urlhaus", "verdict": "clean", "score": 0, "categories": []}
    if status == "ok":
        threat = payload.get("threat") or "unknown"
        online = payload.get("url_status") == "online"
        return {
            "name": "urlhaus",
            "verdict": "malicious" if online else "suspicious",
            "score": 90 if online else 60,
            "categories": [threat] + list(payload.get("tags") or []),
            "reference": payload.get("urlhaus_reference"),
        }
    return {"name": "urlhaus", "verdict": "unavailable", "score": None,
            "categories": [], "error": status or "UNKNOWN"}
