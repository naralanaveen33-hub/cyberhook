"""Request-id propagation, security headers and per-user rate limiting."""
from __future__ import annotations

import time
import uuid

from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings
from app.core.errors import RateLimited
from app.core.logging import correlation_id_ctx, request_id_ctx
from app.core.ratelimit import limiter

_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; "
    "base-uri 'self'; form-action 'self'"
)

_EXEMPT_PREFIXES = ("/health", "/docs", "/redoc", "/api/v1/openapi.json")


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        rid = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request_id_ctx.set(rid)
        correlation_id_ctx.set(request.headers.get("X-Correlation-ID") or rid)
        request.state.request_id = rid
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        response.headers["X-Response-Time-ms"] = f"{(time.perf_counter() - started) * 1000:.1f}"
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Content-Security-Policy", _CSP)
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if settings.environment == "production":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Coarse per-identity limit. Tighter per-endpoint limits live in the routers."""

    async def dispatch(self, request: Request, call_next):
        if request.url.path.startswith(_EXEMPT_PREFIXES) or request.method == "OPTIONS":
            return await call_next(request)
        identity = request.headers.get("Authorization") or (
            request.client.host if request.client else "unknown"
        )
        key = f"global:{hash(identity)}"
        try:
            remaining, reset = limiter.check(key, settings.rate_limit_default_per_min)
        except RateLimited as exc:
            from app.core.errors import _problem

            resp = _problem(429, exc.code, exc.title, exc.detail)
            resp.headers["Retry-After"] = str(exc.retry_after)
            return resp
        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(settings.rate_limit_default_per_min)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(reset)
        return response


def register_middleware(app: FastAPI) -> None:
    # Outermost first: context must exist before anything else can log or error.
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)
