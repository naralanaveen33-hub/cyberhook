"""Incident queue and detail."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select

from app.core.deps import DB, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import NotFound, ValidationFailed
from app.db.enums import IncidentStatus, ReportKind, Severity
from app.db.models import (
    AIAnalysis, Anomaly, Device, Incident, IncidentEvent, Recommendation, Report, UrlScan,
)
from app.schemas.common import ORMModel
from app.services import audit
from app.services.correlation.engine import CAUSALITY_DISCLAIMER
from app.services.incidents.manager import transition

router = APIRouter(prefix="/incidents", tags=["incidents"])

_VALID_SOURCES = {"url_scan", "anomaly", "threat_detection", "network_event", "device_observation"}


class IncidentOut(ORMModel):
    id: uuid.UUID
    reference: str
    title: str
    status: IncidentStatus
    severity: Severity
    risk_score: int | None
    confidence: float
    correlation_rule: str
    summary: str
    primary_device_id: uuid.UUID | None
    event_count: int
    first_event_at: datetime
    last_event_at: datetime
    assigned_to: uuid.UUID | None
    resolved_at: datetime | None
    resolution_note: str | None
    created_at: datetime


class IncidentPatch(BaseModel):
    status: IncidentStatus | None = None
    assigned_to: uuid.UUID | None = None
    resolution_note: str | None = Field(default=None, max_length=2000)


class ManualIncident(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: Severity = Severity.MEDIUM
    summary: str = Field(min_length=3, max_length=2000)
    events: list[dict] = Field(default_factory=list)
    primary_device_id: uuid.UUID | None = None


class AttachEvent(BaseModel):
    source_type: str
    source_id: uuid.UUID
    note: str | None = Field(default=None, max_length=500)


async def _get(db, incident_id: uuid.UUID) -> Incident:
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise NotFound(f"No incident with id {incident_id}")
    return incident


@router.get("", response_model=list[IncidentOut])
async def list_incidents(
    _: RequireViewer, db: DB,
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    severity: Severity | None = None,
    limit: int = Query(default=50, ge=1, le=200),
):
    stmt = select(Incident).order_by(desc(Incident.created_at)).limit(limit)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    return [IncidentOut.model_validate(i) for i in (await db.scalars(stmt)).all()]


@router.get("/summary")
async def summary(_: RequireViewer, db: DB):
    by_status = dict((await db.execute(
        select(Incident.status, func.count()).group_by(Incident.status)
    )).all())
    by_severity = dict((await db.execute(
        select(Incident.severity, func.count())
        .where(Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING]))
        .group_by(Incident.severity)
    )).all())
    resolved = (await db.scalars(
        select(Incident).where(Incident.resolved_at.is_not(None)).limit(200)
    )).all()
    mttr = (
        sum((i.resolved_at - i.created_at).total_seconds() for i in resolved) / len(resolved) / 60
        if resolved else None
    )
    return {
        "by_status": {k.value if hasattr(k, "value") else str(k): v for k, v in by_status.items()},
        "open_by_severity": {k.value if hasattr(k, "value") else str(k): v
                             for k, v in by_severity.items()},
        "mttr_minutes": round(mttr, 1) if mttr else None,
        "disclaimer": CAUSALITY_DISCLAIMER,
    }


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_manual(body: ManualIncident, request: Request, user: RequireAnalyst, db: DB):
    now = datetime.now(timezone.utc)
    count = await db.scalar(select(func.count()).select_from(Incident)) or 0
    incident = Incident(
        id=uuid.uuid4(),
        reference=f"INC-{now.year}-{count + 1:04d}",
        title=body.title,
        severity=body.severity,
        risk_score=None,
        confidence=0.0,
        correlation_rule="manual",
        correlation_key=f"manual|{uuid.uuid4()}",
        summary=f"{body.summary} {CAUSALITY_DISCLAIMER}",
        primary_device_id=body.primary_device_id,
        event_count=0,
        first_event_at=now,
        last_event_at=now,
    )
    db.add(incident)
    await db.flush()

    seq = 0
    for ev in body.events:
        if ev.get("source_type") not in _VALID_SOURCES:
            raise ValidationFailed(f"source_type must be one of {sorted(_VALID_SOURCES)}")
        seq += 1
        db.add(IncidentEvent(
            id=uuid.uuid4(), incident_id=incident.id, source_type=ev["source_type"],
            source_id=uuid.UUID(str(ev["source_id"])), occurred_at=now, sequence_no=seq,
            relation="potentially_related", relation_basis="manual", relation_score=0.0,
            note=ev.get("note"), created_at=now,
        ))
    incident.event_count = seq
    await audit.record(
        db, action="incident.create_manual", actor_id=user.id, actor_label=user.email,
        target_type="incident", target_id=incident.id, ip_address=client_ip(request),
    )
    await db.commit()
    return IncidentOut.model_validate(incident)


@router.get("/{incident_id}", response_model=IncidentOut)
async def get_incident(incident_id: uuid.UUID, _: RequireViewer, db: DB):
    return IncidentOut.model_validate(await _get(db, incident_id))


@router.get("/{incident_id}/events")
async def incident_events(incident_id: uuid.UUID, _: RequireViewer, db: DB):
    incident = await _get(db, incident_id)
    rows = (await db.scalars(
        select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)
        .order_by(IncidentEvent.sequence_no)
    )).all()

    async def summarise(e: IncidentEvent) -> str:
        if e.source_type == "url_scan":
            scan = await db.get(UrlScan, e.source_id)
            return (f"{scan.risk_band.value} scan of {scan.domain} (score {scan.risk_score})"
                    if scan else "scan record")
        if e.source_type == "anomaly":
            anomaly = await db.get(Anomaly, e.source_id)
            return anomaly.description if anomaly else "anomaly record"
        if e.source_type == "device_observation" and incident.primary_device_id:
            device = await db.get(Device, incident.primary_device_id)
            if device:
                return (f"{device.display_name} observed on the network"
                        + ("" if device.is_authorized else " (not recognised by an operator)"))
        return e.note or e.source_type.replace("_", " ")

    return {
        "incident_id": str(incident_id),
        "disclaimer": CAUSALITY_DISCLAIMER,
        "items": [
            {"sequence_no": e.sequence_no, "source_type": e.source_type,
             "source_id": str(e.source_id), "occurred_at": e.occurred_at.isoformat(),
             "relation": e.relation, "relation_basis": e.relation_basis,
             "relation_score": float(e.relation_score), "summary": await summarise(e)}
            for e in rows
        ],
    }


@router.get("/{incident_id}/devices")
async def incident_devices(incident_id: uuid.UUID, _: RequireViewer, db: DB):
    incident = await _get(db, incident_id)
    ids = {incident.primary_device_id} if incident.primary_device_id else set()
    for e in (await db.scalars(
        select(IncidentEvent).where(IncidentEvent.incident_id == incident_id,
                                    IncidentEvent.source_type == "anomaly")
    )).all():
        anomaly = await db.get(Anomaly, e.source_id)
        if anomaly and anomaly.device_id:
            ids.add(anomaly.device_id)
    out = []
    for device_id in ids:
        device = await db.get(Device, device_id)
        if device:
            out.append({"id": str(device.id), "label": device.display_name,
                        "risk_band": device.risk_band.value, "risk_score": device.risk_score,
                        "is_authorized": device.is_authorized})
    return out


@router.get("/{incident_id}/recommendations")
async def incident_recommendations(incident_id: uuid.UUID, _: RequireViewer, db: DB):
    await _get(db, incident_id)
    rows = (await db.scalars(
        select(Recommendation).where(Recommendation.incident_id == incident_id)
    )).all()
    return [{"id": str(r.id), "priority": r.priority.value, "action": r.action,
             "rationale": r.rationale, "category": r.category, "evidence_refs": r.evidence_refs,
             "is_completed": r.is_completed} for r in rows]


@router.get("/{incident_id}/analysis")
async def incident_analysis(incident_id: uuid.UUID, _: RequireViewer, db: DB):
    await _get(db, incident_id)
    row = await db.scalar(
        select(AIAnalysis).where(AIAnalysis.subject_type == "incident",
                                 AIAnalysis.subject_id == incident_id)
        .order_by(desc(AIAnalysis.created_at))
    )
    if row is None:
        raise NotFound("No AI analysis for this incident yet")
    return {"id": str(row.id), "simple_explanation": row.simple_explanation,
            "technical_details": row.technical_details, "evidence_refs": row.evidence_refs,
            "tool_calls": row.tool_calls, "grounding_passed": row.grounding_passed,
            "is_fallback": row.is_fallback, "uncertainty_level": row.uncertainty_level,
            "model_name": row.model_name, "created_at": row.created_at.isoformat()}


@router.patch("/{incident_id}", response_model=IncidentOut)
async def patch_incident(incident_id: uuid.UUID, body: IncidentPatch, request: Request,
                         user: RequireAnalyst, db: DB):
    incident = await _get(db, incident_id)
    if body.status is IncidentStatus.FALSE_POSITIVE and not (body.resolution_note or "").strip():
        raise ValidationFailed("A reason is required when marking an incident as a false positive")
    await transition(db, incident, status=body.status, assigned_to=body.assigned_to,
                     resolution_note=body.resolution_note)
    await audit.record(
        db, action="incident.update", actor_id=user.id, actor_label=user.email,
        target_type="incident", target_id=incident.id, ip_address=client_ip(request),
        details=body.model_dump(exclude_none=True, mode="json"),
    )
    await db.commit()
    return IncidentOut.model_validate(incident)


@router.post("/{incident_id}/events", status_code=status.HTTP_201_CREATED)
async def attach_event(incident_id: uuid.UUID, body: AttachEvent, user: RequireAnalyst, db: DB):
    incident = await _get(db, incident_id)
    if body.source_type not in _VALID_SOURCES:
        raise ValidationFailed(f"source_type must be one of {sorted(_VALID_SOURCES)}")
    seq = await db.scalar(
        select(func.coalesce(func.max(IncidentEvent.sequence_no), 0))
        .where(IncidentEvent.incident_id == incident_id)
    ) or 0
    now = datetime.now(timezone.utc)
    db.add(IncidentEvent(
        id=uuid.uuid4(), incident_id=incident_id, source_type=body.source_type,
        source_id=body.source_id, occurred_at=now, sequence_no=seq + 1,
        relation="potentially_related", relation_basis="manual", relation_score=0.0,
        note=body.note, created_at=now,
    ))
    incident.event_count += 1
    incident.last_event_at = max(incident.last_event_at, now)
    await db.commit()
    return {"ok": True, "sequence_no": seq + 1}


@router.post("/{incident_id}/report", status_code=status.HTTP_202_ACCEPTED)
async def queue_report(incident_id: uuid.UUID, user: RequireAnalyst, db: DB,
                       report_format: str = Query(default="md", alias="format")):
    incident = await _get(db, incident_id)
    from app.services.reports.generator import queue_report as _queue, render

    report = await _queue(db, kind=ReportKind.INCIDENT, title=f"{incident.reference}: {incident.title}",
                          incident_id=incident.id, generated_by=user.id, file_format=report_format)
    # Rendered inline, as in the reports router: incident reports are small, and a
    # queued row nothing ever renders is worse than a slightly slower response.
    await render(db, report)
    await db.commit()
    return {"report_id": str(report.id), "status": report.status.value,
            "file_bytes": report.file_bytes}
