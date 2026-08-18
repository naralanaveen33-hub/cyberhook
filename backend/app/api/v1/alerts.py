"""Alert feed and acknowledgement."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select

from app.core.deps import DB, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import NotFound
from app.db.enums import AlertStatus, Severity
from app.db.models import Alert
from app.events import Event, EventType, bus
from app.schemas.common import ORMModel
from app.services import audit

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertOut(ORMModel):
    id: uuid.UUID
    severity: Severity
    status: AlertStatus
    title: str
    message: str
    source_type: str
    source_id: uuid.UUID | None
    incident_id: uuid.UUID | None
    device_id: uuid.UUID | None
    acknowledged_at: datetime | None
    dismissal_reason: str | None
    created_at: datetime


class DismissRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


@router.get("", response_model=list[AlertOut])
async def list_alerts(_: RequireViewer, db: DB,
                      alert_status: AlertStatus | None = Query(default=None, alias="status"),
                      severity: Severity | None = None,
                      limit: int = Query(default=100, ge=1, le=500)):
    stmt = select(Alert).order_by(desc(Alert.created_at)).limit(limit)
    if alert_status:
        stmt = stmt.where(Alert.status == alert_status)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    return [AlertOut.model_validate(a) for a in (await db.scalars(stmt)).all()]


@router.get("/unacknowledged/count")
async def unacknowledged_count(_: RequireViewer, db: DB):
    total = await db.scalar(
        select(func.count()).select_from(Alert).where(Alert.status == AlertStatus.NEW)
    ) or 0
    by_severity = dict((await db.execute(
        select(Alert.severity, func.count()).where(Alert.status == AlertStatus.NEW)
        .group_by(Alert.severity)
    )).all())
    return {"total": total,
            "by_severity": {k.value if hasattr(k, "value") else str(k): v
                            for k, v in by_severity.items()}}


async def _get(db, alert_id: uuid.UUID) -> Alert:
    alert = await db.get(Alert, alert_id)
    if alert is None:
        raise NotFound(f"No alert with id {alert_id}")
    return alert


@router.post("/{alert_id}/acknowledge", response_model=AlertOut)
async def acknowledge(alert_id: uuid.UUID, request: Request, user: RequireAnalyst, db: DB):
    alert = await _get(db, alert_id)
    alert.status = AlertStatus.ACKNOWLEDGED
    alert.acknowledged_by = user.id
    alert.acknowledged_at = datetime.now(timezone.utc)
    await audit.record(
        db, action="alert.acknowledge", actor_id=user.id, actor_label=user.email,
        target_type="alert", target_id=alert.id, ip_address=client_ip(request),
    )
    await db.commit()
    await bus.publish(Event(EventType.ALERT_ACKNOWLEDGED, {
        "alert_id": str(alert.id), "status": alert.status.value,
        "acknowledged_by": str(user.id),
    }))
    return AlertOut.model_validate(alert)


@router.post("/{alert_id}/dismiss", response_model=AlertOut)
async def dismiss(alert_id: uuid.UUID, body: DismissRequest, request: Request,
                  user: RequireAnalyst, db: DB):
    alert = await _get(db, alert_id)
    alert.status = AlertStatus.DISMISSED
    alert.acknowledged_by = user.id
    alert.acknowledged_at = datetime.now(timezone.utc)
    alert.dismissal_reason = body.reason
    await audit.record(
        db, action="alert.dismiss", actor_id=user.id, actor_label=user.email,
        target_type="alert", target_id=alert.id, ip_address=client_ip(request),
        details={"reason": body.reason},
    )
    await db.commit()
    await bus.publish(Event(EventType.ALERT_ACKNOWLEDGED, {
        "alert_id": str(alert.id), "status": alert.status.value,
    }))
    return AlertOut.model_validate(alert)


@router.post("/acknowledge-all")
async def acknowledge_all(request: Request, user: RequireAnalyst, db: DB,
                          severity: Severity | None = None):
    stmt = select(Alert).where(Alert.status == AlertStatus.NEW)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    rows = (await db.scalars(stmt)).all()
    now = datetime.now(timezone.utc)
    for alert in rows:
        alert.status = AlertStatus.ACKNOWLEDGED
        alert.acknowledged_by = user.id
        alert.acknowledged_at = now
    await audit.record(
        db, action="alert.acknowledge_all", actor_id=user.id, actor_label=user.email,
        ip_address=client_ip(request),
        details={"count": len(rows), "severity": severity.value if severity else "all"},
    )
    await db.commit()
    return {"acknowledged": len(rows)}
