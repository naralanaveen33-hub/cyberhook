"""Input validation and SSRF guard.

Every outbound request in the scanner passes through `resolve_and_guard`. The
guard is enforced here rather than at each call site so no future extractor can
forget it, and it is re-run after every redirect hop.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import idna

from app.core.config import settings
from app.core.errors import ScanRejected

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}

# Scripts that legitimately co-occur with Latin in a hostname are not evidence of
# a homograph attack on their own; mixing beyond this set is what we flag.
_LATIN_OK = {"LATIN", "COMMON", "DIGIT"}
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.I)
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.\-]*):", re.I)


@dataclass(slots=True)
class NormalisedUrl:
    original: str
    normalised: str
    scheme: str
    host: str            # ascii/punycode form, lowercased
    unicode_host: str    # display form
    port: int | None
    path: str
    query: str
    has_punycode: bool
    homograph_suspected: bool
    has_at_symbol: bool
    is_ip_literal: bool


def normalise(raw: str) -> NormalisedUrl:
    """Parse and canonicalise. Raises ScanRejected on anything outside policy."""
    if not raw or not raw.strip():
        raise ScanRejected("URL is empty", errors=[{"field": "url", "code": "EMPTY"}])
    raw = raw.strip()
    if len(raw) > MAX_URL_LENGTH:
        raise ScanRejected(
            f"URL exceeds {MAX_URL_LENGTH} characters",
            errors=[{"field": "url", "code": "TOO_LONG"}],
        )
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ScanRejected(
            "URL contains control characters", errors=[{"field": "url", "code": "CONTROL_CHARS"}]
        )

    # A scheme-like prefix must be judged as a scheme, not silently turned into a
    # hostname: "javascript:alert(1)" would otherwise be rewritten to
    # "http://javascript:alert(1)" and rejected for a bogus reason.
    if scheme_prefix := _SCHEME_RE.match(raw):
        found = scheme_prefix.group(1).lower()
        if found not in ALLOWED_SCHEMES:
            raise ScanRejected(
                f"scheme '{found}' is not permitted",
                errors=[{"field": "url", "code": "SCHEME_NOT_ALLOWED"}],
            )
    elif "://" not in raw:
        raw = "http://" + raw  # bare hosts are common in pasted links

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScanRejected(
            f"scheme '{scheme}' is not permitted",
            errors=[{"field": "url", "code": "SCHEME_NOT_ALLOWED"}],
        )

    has_at = "@" in parts.netloc
    userinfo, _, hostport = parts.netloc.rpartition("@")
    del userinfo  # credentials are stripped and never forwarded

    if hostport.startswith("["):  # IPv6 literal
        host, _, rest = hostport[1:].partition("]")
        port_s = rest.lstrip(":") or ""
    else:
        host, _, port_s = hostport.partition(":")

    host = host.strip().rstrip(".").lower()
    if not host:
        raise ScanRejected("URL has no host", errors=[{"field": "url", "code": "NO_HOST"}])

    port: int | None = None
    if port_s:
        if not port_s.isdigit() or not (0 < int(port_s) < 65536):
            raise ScanRejected("invalid port", errors=[{"field": "url", "code": "BAD_PORT"}])
        port = int(port_s)

    unicode_host = host
    homograph = False
    if any(ord(c) > 127 for c in host):
        host = unicodedata.normalize("NFKC", host)
        homograph = _mixed_script(host)
        try:
            host = idna.encode(host, uts46=True).decode("ascii")
        except idna.IDNAError as e:
            raise ScanRejected(
                "hostname is not encodable as IDNA",
                errors=[{"field": "url", "code": "BAD_IDNA"}],
            ) from e

    is_ip = _is_ip_literal(host)
    has_puny = any(label.startswith("xn--") for label in host.split("."))
    if has_puny:
        try:
            unicode_host = idna.decode(host)
            homograph = homograph or _mixed_script(unicode_host)
        except idna.IDNAError:
            homograph = True

    if not is_ip:
        labels = host.split(".")
        if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
            raise ScanRejected(
                "hostname is not a valid domain",
                errors=[{"field": "url", "code": "BAD_HOSTNAME"}],
            )

    netloc = f"[{host}]" if ":" in host else host  # bracket IPv6 literals
    if port:
        netloc = f"{netloc}:{port}"
    normalised = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))

    return NormalisedUrl(
        original=raw,
        normalised=normalised,
        scheme=scheme,
        host=host,
        unicode_host=unicode_host,
        port=port,
        path=parts.path or "/",
        query=parts.query,
        has_punycode=has_puny,
        homograph_suspected=homograph,
        has_at_symbol=has_at,
        is_ip_literal=is_ip,
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _mixed_script(text: str) -> bool:
    scripts = set()
    for ch in text:
        if ch in ".-_" or ch.isdigit():
            continue
        try:
            name = unicodedata.name(ch).split()[0]
        except ValueError:
            return True
        scripts.add(name)
    return bool(scripts - _LATIN_OK) and bool(scripts & _LATIN_OK)


def is_blocked_ip(ip: str) -> str | None:
    """Returns a reason string when the address must not be contacted."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unparseable address"
    if settings.allow_private_scan_targets:
        return None
    checks = (
        (addr.is_loopback, "loopback"),
        (addr.is_private, "private/RFC1918"),
        (addr.is_link_local, "link-local"),
        (addr.is_multicast, "multicast"),
        (addr.is_reserved, "reserved"),
        (addr.is_unspecified, "unspecified"),
    )
    for failed, reason in checks:
        if failed:
            return reason
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return "CGNAT"
    if addr.version == 6 and addr in ipaddress.ip_network("fc00::/7"):
        return "unique-local"
    return None


def resolve_and_guard(host: str) -> list[str]:
    """Resolve a host and refuse if any answer points inside the perimeter.

    All answers are checked, not just the first: a DNS rebinding-style record set
    that mixes a public and a private address must be rejected outright.
    """
    if _is_ip_literal(host):
        addrs = [host]
    else:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as e:
            raise ScanRejected(
                f"hostname does not resolve: {host}",
                errors=[{"field": "url", "code": "DNS_FAILURE"}],
            ) from e
        addrs = list(dict.fromkeys(info[4][0] for info in infos))
    if not addrs:
        raise ScanRejected("hostname resolved to no addresses",
                           errors=[{"field": "url", "code": "DNS_EMPTY"}])
    for ip in addrs:
        if reason := is_blocked_ip(ip):
            raise ScanRejected(
                f"target resolves to a {reason} address, which is not scannable",
                errors=[{"field": "url", "code": "BLOCKED_TARGET"}],
            )
    return addrs
