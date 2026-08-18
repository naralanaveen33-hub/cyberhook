"""AI security story: a plain-language narrative of a recent window."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.runner import _persist_fallback, _run_model, uncertainty_level
from app.agent.prompts import PROMPT_VERSION, ROUTES
from app.agent import guard
from app.core.config import settings
from app.db.enums import AnalysisKind, IncidentStatus
from app.db.models import AIAnalysis, Anomaly, Device, Incident, ThreatDetection, UrlScan
from app.events import Event, EventType, bus


async def _gather(db: AsyncSession, since: datetime) -> dict:
    scans = (await db.scalars(
        select(UrlScan).where(UrlScan.created_at >= since).order_by(desc(UrlScan.risk_score)).limit(10)
    )).all()
    anomalies = (await db.scalars(
        select(Anomaly).where(Anomaly.detected_at >= since).order_by(desc(Anomaly.detected_at)).limit(10)
    )).all()
    incidents = (await db.scalars(
        select(Incident).where(Incident.created_at >= since).order_by(desc(Incident.created_at)).limit(10)
    )).all()
    new_devices = (await db.scalars(
        select(Device).where(Device.first_seen_at >= since).limit(10)
    )).all()
    detections = await db.scalar(
        select(func.count()).select_from(ThreatDetection).where(ThreatDetection.detected_at >= since)
    )
    return {
        "window": {"from": since.isoformat(), "to": datetime.now(timezone.utc).isoformat()},
        "evidence_refs": (
            [{"type": "url_scan", "id": str(s.id)} for s in scans]
            + [{"type": "anomaly", "id": str(a.id), "code": a.kind.value} for a in anomalies]
            + [{"type": "incident", "id": str(i.id)} for i in incidents]
            + [{"type": "device", "id": str(d.id)} for d in new_devices]
        ),
        "data": {
            "scans": [{"id": str(s.id), "domain": s.domain, "score": s.risk_score,
                       "band": s.risk_band.value, "at": s.created_at.isoformat()} for s in scans],
            "anomalies": [{"id": str(a.id), "kind": a.kind.value, "severity": a.severity.value,
                           "deviation_sigma": float(a.deviation_sigma) if a.deviation_sigma else None,
                           "baseline_samples": a.baseline_samples,
                           "at": a.detected_at.isoformat()} for a in anomalies],
            "incidents": [{"id": str(i.id), "reference": i.reference, "title": i.title,
                           "severity": i.severity.value, "status": i.status.value,
                           "event_count": i.event_count} for i in incidents],
            "new_devices": [{"id": str(d.id), "label": d.display_name,
                             "risk_band": d.risk_band.value} for d in new_devices],
            "detection_count": int(detections or 0),
        },
        "causality_note": "Events are listed chronologically. No causal relationship is asserted.",
    }


async def generate_story(db: AsyncSession, hours: int = 24,
                         requested_by: uuid.UUID | None = None) -> AIAnalysis:
    import time

    started = time.perf_counter()
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    bundle = await _gather(db, since)
    evidence = {"security_story": {"ok": True, "tool": "security_story",
                                   "evidence_refs": bundle["evidence_refs"],
                                   "data": bundle["data"], "coverage": 1.0, "unavailable": []}}
    story_id = uuid.uuid4()
    counts = bundle["data"]
    populated = any(counts[k] for k in ("scans", "anomalies", "incidents", "new_devices"))
    level = uncertainty_level(0.8 if populated else 0.0, 1.0 if populated else 0.0)
    ctx = {"confidence": 0.8 if populated else 0.0, "coverage": 1.0 if populated else 0.0,
           "band": None, "score": None, "label": f"the last {hours} hours"}

    if not settings.llm_available or not populated:
        return await _persist_fallback(
            db, AnalysisKind.SECURITY_STORY, "window", story_id, evidence, [], [], level, ctx,
            requested_by,
            "LLM not configured" if not settings.llm_available else "no activity in window",
            started,
        )

    trace: list[dict] = []
    try:
        output, tokens = await _run_model(
            db, "window", story_id, evidence, level, ROUTES["SECURITY_STORY"], None, trace, "scan_id"
        )
    except Exception as e:
        return await _persist_fallback(
            db, AnalysisKind.SECURITY_STORY, "window", story_id, evidence, trace, [], level, ctx,
            requested_by, f"model call failed: {type(e).__name__}", started,
        )

    verdict = guard.verify(output, evidence, coverage=1.0, anonymiser=False)
    if not verdict.passed:
        return await _persist_fallback(
            db, AnalysisKind.SECURITY_STORY, "window", story_id, evidence, trace, [], level, ctx,
            requested_by, verdict.notes, started,
        )

    analysis = AIAnalysis(
        id=story_id, kind=AnalysisKind.SECURITY_STORY, subject_type="window", subject_id=story_id,
        requested_by=requested_by, simple_explanation=output["simple_explanation"],
        technical_details=output["technical_details"],
        evidence_refs=output.get("evidence_refs") or [], evidence_snapshot=evidence,
        tool_calls=trace, unavailable=output.get("unavailable") or [],
        model_name=settings.llm_model, prompt_version=PROMPT_VERSION, grounding_passed=True,
        uncertainty_level=level, input_tokens=tokens[0], output_tokens=tokens[1],
        duration_ms=int((time.perf_counter() - started) * 1000),
        created_at=datetime.now(timezone.utc),
    )
    db.add(analysis)
    await db.flush()
    await bus.publish(Event(EventType.AI_ANALYSIS_READY, {
        "analysis_id": str(analysis.id), "subject_type": "window",
        "subject_id": str(story_id), "kind": "SECURITY_STORY", "grounding_passed": True,
    }))
    return analysis
