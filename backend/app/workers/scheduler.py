"""Background workers: correlation sweep, device rescore, retention, scheduled reports.

ponytail: asyncio tasks in-process, no Celery. One backend container is the
deployment shape; if that changes, these move to a worker process unchanged.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select

from app.core.config import settings
from app.db.session import SessionLocal

log = logging.getLogger(__name__)

_tasks: list[asyncio.Task] = []

CORRELATION_SWEEP_SECONDS = 60
DEVICE_RESCORE_SECONDS = 300
RETENTION_SECONDS = 3600
REPORT_QUEUE_SECONDS = 30


async def _loop(name: str, interval: int, fn) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            async with SessionLocal() as db:
                result = await fn(db)
                await db.commit()
            if result:
                log.info("worker completed", extra={"worker": name, "result": str(result)[:200]})
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("worker failed", extra={"worker": name})


async def _correlation_sweep(db):
    """Catches rules whose minimum-count condition completes without a new event."""
    from app.services.correlation.engine import evaluate

    incidents = await evaluate(db)
    return f"{len(incidents)} incident(s)" if incidents else None


async def _device_rescore(db):
    from app.services.network.device_risk import rescore_all

    count = await rescore_all(db)
    return f"{count} device(s) rescored" if count else None


async def _pending_reports(db):
    """Safety net for rows queued elsewhere — the agent's report_generator tool
    creates a QUEUED report without rendering it."""
    from app.db.enums import ReportStatus
    from app.db.models import Report
    from app.services.reports.generator import render

    pending = (await db.scalars(
        select(Report).where(Report.status == ReportStatus.QUEUED).limit(5)
    )).all()
    for report in pending:
        await render(db, report)
    return f"{len(pending)} report(s) rendered" if pending else None


async def _retention(db):
    from app.db.models import DeviceObservation, NetworkEvent, TrafficStatistic, UrlScan

    now = datetime.now(timezone.utc)
    removed = {}
    for model, column, days in (
        (NetworkEvent, NetworkEvent.occurred_at, settings.retention_network_events_days),
        (DeviceObservation, DeviceObservation.observed_at, settings.retention_network_events_days),
        (TrafficStatistic, TrafficStatistic.bucket_start, settings.retention_traffic_days),
        (UrlScan, UrlScan.created_at, settings.retention_scans_days),
    ):
        cutoff = now - timedelta(days=days)
        result = await db.execute(delete(model).where(column < cutoff))
        if result.rowcount:
            removed[model.__tablename__] = result.rowcount
    # audit_logs, incidents and reports are never auto-deleted.
    return removed or None


async def start_workers() -> None:
    if settings.environment == "test":
        return
    _tasks.append(asyncio.create_task(
        _loop("correlation", CORRELATION_SWEEP_SECONDS, _correlation_sweep)))
    _tasks.append(asyncio.create_task(
        _loop("device_rescore", DEVICE_RESCORE_SECONDS, _device_rescore)))
    _tasks.append(asyncio.create_task(
        _loop("reports", REPORT_QUEUE_SECONDS, _pending_reports)))
    _tasks.append(asyncio.create_task(
        _loop("retention", RETENTION_SECONDS, _retention)))
    log.info("background workers started", extra={"count": len(_tasks)})


async def stop_workers() -> None:
    for task in _tasks:
        task.cancel()
    if _tasks:
        await asyncio.gather(*_tasks, return_exceptions=True)
    _tasks.clear()
    log.info("background workers stopped")
