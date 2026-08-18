"""incident_db and report_generator."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import desc, select

from app.agent.tools.base import envelope, failure, ref, tool
from app.db.enums import IncidentStatus, ReportKind, Severity
from app.db.models import Anomaly, Device, Incident, IncidentEvent, Report, UrlScan

#: Injected into every incident payload so the constraint travels with the data,
#: not only with the system prompt. Reuses the engine's wording so the API, the
#: reports and the model all state the rule identically.
from app.services.correlation.engine import CAUSALITY_DISCLAIMER

CAUSALITY_NOTE = (
    f"{CAUSALITY_DISCLAIMER} Grouping is temporal and entity-based. "
    "Describe these as potentially related events."
)


@tool("incident_db",
      "Query stored incidents. With incident_id, returns one incident with its full "
      "event chain; otherwise returns a filtered list.",
      {"type": "object",
       "properties": {
           "incident_id": {"type": ["string", "null"]},
           "status": {"type": ["string", "null"],
                      "enum": [*[s.value for s in IncidentStatus], None]},
           "severity": {"type": ["string", "null"],
                        "enum": [*[s.value for s in Severity], None]},
           "limit": {"type": "integer", "minimum": 1, "maximum": 50}}})
async def incident_db(db, incident_id: str | None = None, status: str | None = None,
                      severity: str | None = None, limit: int = 20) -> dict:
    if incident_id:
        try:
            incident = await db.get(Incident, uuid.UUID(incident_id))
        except (ValueError, AttributeError):
            return failure("incident_db", "BAD_ARG", f"incident_id {incident_id} is not a UUID")
        if incident is None:
            return failure("incident_db", "NOT_FOUND", f"No incident with id {incident_id}")

        events = (await db.scalars(
            select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
            .order_by(IncidentEvent.sequence_no)
        )).all()
        device = (
            await db.get(Device, incident.primary_device_id) if incident.primary_device_id else None
        )
        refs = [ref("incident", incident.id)]
        refs += [ref(e.source_type, e.source_id) for e in events]

        # Resolve what each linked event actually was. Without this the model is
        # handed a chain of bare identifiers and has to spend tool calls before it
        # can say anything concrete — and any figure it quotes before doing so is
        # correctly rejected as ungrounded.
        details: dict[str, dict] = {}
        for event in events:
            if event.source_type == "anomaly":
                anomaly = await db.get(Anomaly, event.source_id)
                if anomaly:
                    details[str(event.source_id)] = {
                        "kind": anomaly.kind.value,
                        "severity": anomaly.severity.value,
                        "detector": anomaly.detector,
                        "description": anomaly.description,
                        "observed_value": float(anomaly.observed_value)
                        if anomaly.observed_value is not None else None,
                        "baseline_value": float(anomaly.baseline_value)
                        if anomaly.baseline_value is not None else None,
                        "deviation_sigma": float(anomaly.deviation_sigma)
                        if anomaly.deviation_sigma is not None else None,
                        "baseline_samples": anomaly.baseline_samples,
                        "confidence": float(anomaly.confidence),
                    }
            elif event.source_type == "url_scan":
                scan = await db.get(UrlScan, event.source_id)
                if scan:
                    details[str(event.source_id)] = {
                        "domain": scan.domain,
                        "risk_score": scan.risk_score,
                        "risk_band": scan.risk_band.value,
                        "confidence": float(scan.confidence),
                        "evidence_coverage": float(scan.evidence_coverage),
                    }

        return envelope(
            "incident_db",
            {
                "incident": {
                    "id": str(incident.id), "reference": incident.reference, "title": incident.title,
                    "status": incident.status.value, "severity": incident.severity.value,
                    "risk_score": incident.risk_score, "confidence": float(incident.confidence),
                    "correlation_rule": incident.correlation_rule,
                    "correlation_key": incident.correlation_key,
                    "summary": incident.summary, "event_count": incident.event_count,
                    "first_event_at": incident.first_event_at.isoformat(),
                    "last_event_at": incident.last_event_at.isoformat(),
                },
                "events": [
                    {
                        "sequence_no": e.sequence_no, "source_type": e.source_type,
                        "source_id": str(e.source_id), "occurred_at": e.occurred_at.isoformat(),
                        "relation": e.relation, "relation_basis": e.relation_basis,
                        "relation_score": float(e.relation_score), "note": e.note,
                        "detail": details.get(str(e.source_id)),
                    }
                    for e in events
                ],
                "devices": (
                    [{"id": str(device.id), "risk_band": device.risk_band.value,
                      "is_authorized": device.is_authorized}] if device else []
                ),
                "causality_note": CAUSALITY_NOTE,
            },
            evidence_refs=refs,
            coverage=1.0 if events else 0.5,
        )

    stmt = select(Incident).order_by(desc(Incident.created_at))
    if status:
        stmt = stmt.where(Incident.status == IncidentStatus(status))
    if severity:
        stmt = stmt.where(Incident.severity == Severity(severity))
    rows = (await db.scalars(stmt.limit(min(limit, 50)))).all()
    return envelope(
        "incident_db",
        {
            "incidents": [
                {"id": str(i.id), "reference": i.reference, "title": i.title,
                 "status": i.status.value, "severity": i.severity.value,
                 "risk_score": i.risk_score, "event_count": i.event_count,
                 "first_event_at": i.first_event_at.isoformat(),
                 "last_event_at": i.last_event_at.isoformat()}
                for i in rows
            ],
            "count": len(rows),
            "causality_note": CAUSALITY_NOTE,
        },
        evidence_refs=[ref("incident", i.id) for i in rows],
    )


@tool("report_generator",
      "Queue a report built from evidence already cited in this analysis. Cannot "
      "introduce new facts.",
      {"type": "object",
       "properties": {
           "kind": {"type": "string", "enum": [k.value for k in ReportKind]},
           "incident_id": {"type": ["string", "null"]},
           "title": {"type": "string"},
           "format": {"type": "string", "enum": ["md", "html", "pdf"]}},
       "required": ["kind", "title"]},
      writes=True)
async def report_generator(db, kind: str, title: str, incident_id: str | None = None,
                           format: str = "md", _analysis_id: uuid.UUID | None = None,
                           _evidence_refs: list[dict] | None = None) -> dict:
    try:
        inc_uuid = uuid.UUID(incident_id) if incident_id else None
    except ValueError:
        return failure("report_generator", "BAD_ARG", f"incident_id {incident_id} is not a UUID")

    report = Report(
        id=uuid.uuid4(),
        kind=ReportKind(kind),
        title=title[:255],
        incident_id=inc_uuid,
        analysis_id=_analysis_id,
        evidence_refs=_evidence_refs or [],
        file_format=format,
    )
    db.add(report)
    await db.flush()
    return envelope(
        "report_generator",
        {"report_id": str(report.id), "status": report.status.value, "kind": report.kind.value},
        evidence_refs=(_evidence_refs or []) + [ref("report", report.id)],
    )
