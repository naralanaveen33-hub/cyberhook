from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter
from sqlalchemy import func, select

from app import __version__
from app.core.config import settings
from app.core.deps import DB
from app.db.models import DeviceObservation

router = APIRouter(tags=["health"])


@router.get("/health")
async def health():
    return {"status": "ok", "service": settings.app_name, "version": __version__}


@router.get("/health/ready")
async def ready(db: DB):
    checks: dict[str, str] = {}
    try:
        await db.execute(select(1))
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "unavailable"

    last_batch = await db.scalar(select(func.max(DeviceObservation.observed_at)))
    if last_batch is None:
        checks["monitor"] = "no_data"
    else:
        stale = datetime.now(timezone.utc) - last_batch > timedelta(
            seconds=settings.monitor_heartbeat_stale_seconds
        )
        checks["monitor"] = "stale" if stale else "ok"

    checks["llm"] = "configured" if settings.llm_available else "disabled"
    ready_flag = checks["database"] == "ok"
    return {"status": "ready" if ready_flag else "degraded", "checks": checks,
            "last_monitor_batch": last_batch.isoformat() if last_batch else None}
