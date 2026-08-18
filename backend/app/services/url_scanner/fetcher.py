"""The single outbound HTTP path used by the scanner.

Every constraint lives here so no extractor can bypass one: scheme allowlist,
per-hop SSRF re-check, connect/read timeouts, redirect cap, byte cap, no cookies,
no credentials, no auth headers, and no download is ever followed or executed.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from app.core.config import settings
from app.core.errors import ScanRejected
from app.services.url_scanner.validator import normalise, resolve_and_guard

log = logging.getLogger(__name__)

#: Only markup is inspected. Anything else is recorded and left unread.
_INSPECTABLE = ("text/html", "application/xhtml+xml", "text/plain")


@dataclass(slots=True)
class Hop:
    n: int
    url: str
    status: int | None
    host: str
    host_ip: str | None
    tls: bool
    cross_domain: bool
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "n": self.n, "url": self.url, "status": self.status, "host": self.host,
            "host_ip": self.host_ip, "tls": self.tls, "cross_domain": self.cross_domain,
            "error": self.error,
        }


@dataclass(slots=True)
class FetchResult:
    final_url: str
    status: int | None
    hops: list[Hop] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    content_type: str | None = None
    truncated: bool = False
    redirect_limit_hit: bool = False
    resolved_ip: str | None = None
    duration_ms: int = 0
    error: str | None = None
    downloadable: bool = False

    @property
    def redirect_count(self) -> int:
        return max(0, len(self.hops) - 1)


async def safe_fetch(url: str) -> FetchResult:
    """Walk the redirect chain manually, re-guarding every hop."""
    started = time.perf_counter()
    current = url
    hops: list[Hop] = []
    result = FetchResult(final_url=url, status=None)
    seen: set[str] = set()

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=httpx.Timeout(
            connect=settings.scan_connect_timeout,
            read=settings.scan_read_timeout,
            write=settings.scan_connect_timeout,
            pool=settings.scan_connect_timeout,
        ),
        headers={
            "User-Agent": settings.scan_user_agent,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
            "Accept-Language": "en",
        },
        max_redirects=0,
        verify=True,
        cookies=None,
        trust_env=False,
    ) as client:
        for n in range(settings.scan_max_redirects + 1):
            try:
                parsed = normalise(current)
            except ScanRejected as e:
                hops.append(Hop(n, current, None, "", None, False, False, error=e.detail))
                result.error = e.detail
                break

            if parsed.normalised in seen:
                result.error = "redirect loop detected"
                break
            seen.add(parsed.normalised)

            try:
                ips = resolve_and_guard(parsed.host)
                ip = ips[0]
            except ScanRejected as e:
                hops.append(Hop(n, current, None, parsed.host, None, parsed.scheme == "https", False, error=e.detail))
                result.error = e.detail
                break

            cross = bool(hops) and hops[-1].host != parsed.host
            try:
                # Cheap HEAD first: identifies downloads before any body is pulled.
                head = await client.head(parsed.normalised)
                ctype = (head.headers.get("content-type") or "").split(";")[0].strip().lower()
                disposition = head.headers.get("content-disposition", "")
                if head.status_code in (405, 501) or (head.status_code >= 400 and head.status_code != 404):
                    ctype, disposition = "", ""  # server dislikes HEAD; fall through to GET
                if "attachment" in disposition.lower() or (
                    ctype and ctype not in _INSPECTABLE and head.status_code < 300
                ):
                    result.downloadable = True
                    result.status = head.status_code
                    result.content_type = ctype or None
                    result.headers = {k.lower(): v for k, v in head.headers.items()}
                    hops.append(Hop(n, parsed.normalised, head.status_code, parsed.host, ip,
                                    parsed.scheme == "https", cross))
                    result.final_url = parsed.normalised
                    result.resolved_ip = ip
                    break

                response = await client.get(parsed.normalised)
            except httpx.TimeoutException:
                hops.append(Hop(n, parsed.normalised, None, parsed.host, ip, parsed.scheme == "https", cross, error="timeout"))
                result.error = "timeout"
                break
            except httpx.HTTPError as e:
                hops.append(Hop(n, parsed.normalised, None, parsed.host, ip, parsed.scheme == "https", cross, error=type(e).__name__))
                result.error = f"transport error: {type(e).__name__}"
                break

            hops.append(Hop(n, parsed.normalised, response.status_code, parsed.host, ip,
                            parsed.scheme == "https", cross))
            result.status = response.status_code
            result.final_url = parsed.normalised
            result.resolved_ip = ip
            result.headers = {k.lower(): v for k, v in response.headers.items()}
            result.content_type = (response.headers.get("content-type") or "").split(";")[0].strip() or None

            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if not location:
                    result.error = "redirect without location header"
                    break
                if n == settings.scan_max_redirects:
                    result.redirect_limit_hit = True
                    break
                current = urljoin(parsed.normalised, location)
                continue

            if (result.content_type or "").lower() in _INSPECTABLE:
                raw = response.content[: settings.scan_max_bytes]
                result.truncated = len(response.content) > settings.scan_max_bytes
                result.body = raw.decode(response.encoding or "utf-8", errors="replace")
            break
        else:
            result.redirect_limit_hit = True

    result.hops = hops
    result.duration_ms = int((time.perf_counter() - started) * 1000)
    return result
