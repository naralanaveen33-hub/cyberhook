"""FastAPI application factory."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.core.config import settings
from app.core.errors import register_error_handlers
from app.core.logging import configure_logging
from app.core.middleware import register_middleware
from app.events import bus

log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.log_level)
    log.info("starting", extra={"version": __version__, "env": settings.environment})

    from app.events import subscribers
    subscribers.register_all()

    from app.db.seed import seed_all
    from app.db.session import SessionLocal
    try:
        async with SessionLocal() as db:
            await seed_all(db)
    except Exception:
        log.exception("seeding skipped")

    from app.workers.scheduler import start_workers, stop_workers
    await start_workers()

    yield

    await stop_workers()
    await bus.drain()
    log.info("stopped")


def create_app() -> FastAPI:
    app = FastAPI(
        title="CyberSentinel API",
        version=__version__,
        description="Unified defensive security command centre: URL risk gateway + authorized network monitoring.",
        openapi_url=f"{settings.api_prefix}/openapi.json",
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Correlation-ID"],
        expose_headers=["X-Request-ID", "X-RateLimit-Remaining", "Retry-After"],
    )
    register_middleware(app)
    register_error_handlers(app)

    from app.api.v1 import (
        ai, alerts, analytics, config as config_api, dashboard, devices, gateway, health,
        incidents, internal, network, reports, scans, settings as settings_api, threats,
        timeline, traffic, ws,
    )

    app.include_router(health.router)
    p = settings.api_prefix
    for module in (
        ai, alerts, analytics, config_api, dashboard, devices, gateway, incidents, internal,
        network, reports, scans, settings_api, threats, timeline, traffic,
    ):
        app.include_router(module.router, prefix=p)
    from app.api.v1 import auth
    app.include_router(auth.router, prefix=p)
    app.include_router(ws.router)  # /ws is not under the versioned prefix

    return app


app = create_app()
