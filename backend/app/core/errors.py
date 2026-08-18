"""RFC7807-shaped errors, uniform across the API."""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_ctx

log = logging.getLogger(__name__)
_BASE = "https://cybersentinel/errors/"


class AppError(Exception):
    """Domain error carrying an HTTP status and a stable machine code."""

    status_code = 400
    code = "bad_request"
    title = "Bad request"

    def __init__(self, detail: str = "", *, errors: list[dict] | None = None):
        self.detail = detail or self.title
        self.errors = errors or []
        super().__init__(self.detail)


class NotFound(AppError):
    status_code, code, title = 404, "not_found", "Resource not found"


class Conflict(AppError):
    status_code, code, title = 409, "conflict", "Conflict"


class Unauthenticated(AppError):
    status_code, code, title = 401, "unauthenticated", "Authentication required"


class Forbidden(AppError):
    status_code, code, title = 403, "forbidden", "Not permitted"


class ValidationFailed(AppError):
    status_code, code, title = 422, "validation_failed", "Validation failed"


class RateLimited(AppError):
    status_code, code, title = 429, "rate_limited", "Too many requests"

    def __init__(self, detail: str = "", retry_after: int = 60):
        self.retry_after = retry_after
        super().__init__(detail)


class UpstreamUnavailable(AppError):
    status_code, code, title = 503, "upstream_unavailable", "Upstream unavailable"


class ScanRejected(AppError):
    """Input passed schema validation but violates scanning safety policy."""

    status_code, code, title = 422, "scan_rejected", "URL rejected by safety policy"


def _problem(status: int, code: str, title: str, detail: str, errors: list[dict] | None = None) -> JSONResponse:
    body = {
        "type": f"{_BASE}{code}",
        "title": title,
        "status": status,
        "detail": detail,
        "request_id": request_id_ctx.get(),
    }
    if errors:
        body["errors"] = errors
    return JSONResponse(status_code=status, content=body)


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError):
        resp = _problem(exc.status_code, exc.code, exc.title, exc.detail, exc.errors)
        if isinstance(exc, RateLimited):
            resp.headers["Retry-After"] = str(exc.retry_after)
        return resp

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        errors = [
            {"field": ".".join(str(p) for p in e["loc"][1:]) or str(e["loc"][0]), "code": e["type"]}
            for e in exc.errors()
        ]
        detail = "; ".join(f"{e['field']}: {e['code']}" for e in errors) or "invalid request"
        return _problem(422, "validation_failed", "Validation failed", detail, errors)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        titles = {401: "Authentication required", 403: "Not permitted", 404: "Resource not found"}
        return _problem(
            exc.status_code,
            {401: "unauthenticated", 403: "forbidden", 404: "not_found"}.get(exc.status_code, "http_error"),
            titles.get(exc.status_code, "Request failed"),
            str(exc.detail),
        )

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):
        log.exception("unhandled error", extra={"error_type": type(exc).__name__})
        return _problem(500, "internal_error", "Internal error", "An unexpected error occurred.")
