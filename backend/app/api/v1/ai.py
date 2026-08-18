"""AI investigation endpoints."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select

from app.core.config import settings
from app.core.deps import DB, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import NotFound, ValidationFailed
from app.db.models import AIAnalysis, Recommendation, ToolConfig
from app.schemas.common import ORMModel
from app.services import audit

router = APIRouter(prefix="/ai", tags=["ai"])

_SUBJECTS = {"url_scan", "device", "incident"}


class InvestigateRequest(BaseModel):
    subject_type: str
    subject_id: uuid.UUID
    question: str | None = Field(default=None, max_length=500)


class StoryRequest(BaseModel):
    hours: int = Field(default=24, ge=1, le=168)


class AnalysisOut(ORMModel):
    id: uuid.UUID
    kind: str
    subject_type: str
    subject_id: uuid.UUID
    simple_explanation: str
    technical_details: str
    evidence_refs: list
    tool_calls: list
    unavailable: list
    model_name: str
    prompt_version: str
    grounding_passed: bool
    grounding_notes: str | None
    is_fallback: bool
    uncertainty_level: str
    duration_ms: int | None
    # Exposed so cost and latency are visible in the UI rather than only in the row.
    input_tokens: int | None = None
    output_tokens: int | None = None
    created_at: datetime


class RecommendationOut(ORMModel):
    id: uuid.UUID
    priority: str
    action: str
    rationale: str
    category: str
    evidence_refs: list
    is_completed: bool
    created_at: datetime


@router.post("/investigate", response_model=AnalysisOut, status_code=status.HTTP_201_CREATED)
async def investigate(body: InvestigateRequest, request: Request, user: RequireAnalyst, db: DB):
    if body.subject_type not in _SUBJECTS:
        raise ValidationFailed(f"subject_type must be one of {sorted(_SUBJECTS)}")
    from app.agent.runner import analyse

    analysis = await analyse(
        db, body.subject_type, body.subject_id, requested_by=user.id, question=body.question
    )
    await audit.record(
        db, action="ai.investigate", actor_id=user.id, actor_label=user.email,
        target_type=body.subject_type, target_id=body.subject_id, ip_address=client_ip(request),
        details={"analysis_id": str(analysis.id), "grounded": analysis.grounding_passed},
    )
    await db.commit()
    return AnalysisOut.model_validate(analysis)


@router.post("/story", response_model=AnalysisOut, status_code=status.HTTP_201_CREATED)
async def security_story(body: StoryRequest, user: RequireAnalyst, db: DB):
    """Plain-language narrative of the last N hours, built from stored evidence."""
    from app.agent.story import generate_story

    analysis = await generate_story(db, hours=body.hours, requested_by=user.id)
    await db.commit()
    return AnalysisOut.model_validate(analysis)


@router.get("/analysis", response_model=list[AnalysisOut])
async def list_analysis(
    _: RequireViewer,
    db: DB,
    subject_type: str | None = None,
    subject_id: uuid.UUID | None = None,
    limit: int = Query(default=25, ge=1, le=100),
):
    stmt = select(AIAnalysis).order_by(desc(AIAnalysis.created_at)).limit(limit)
    if subject_type:
        stmt = stmt.where(AIAnalysis.subject_type == subject_type)
    if subject_id:
        stmt = stmt.where(AIAnalysis.subject_id == subject_id)
    return [AnalysisOut.model_validate(r) for r in (await db.scalars(stmt)).all()]


@router.get("/analysis/{analysis_id}", response_model=AnalysisOut)
async def get_analysis(analysis_id: uuid.UUID, _: RequireViewer, db: DB):
    row = await db.get(AIAnalysis, analysis_id)
    if row is None:
        raise NotFound(f"No analysis with id {analysis_id}")
    return AnalysisOut.model_validate(row)


@router.get("/analysis/{analysis_id}/recommendations", response_model=list[RecommendationOut])
async def get_recommendations(analysis_id: uuid.UUID, _: RequireViewer, db: DB):
    rows = (await db.scalars(
        select(Recommendation).where(Recommendation.analysis_id == analysis_id)
    )).all()
    return [RecommendationOut.model_validate(r) for r in rows]


@router.get("/tools")
async def list_tools(_: RequireViewer, db: DB):
    """Powers the tool-trace panel: what exists, and what is switched on."""
    from app.agent.tools import TOOL_REGISTRY

    configs = {c.tool_name: c for c in (await db.scalars(select(ToolConfig))).all()}
    return {
        "llm_enabled": settings.llm_available,
        "model": settings.llm_model if settings.llm_available else None,
        "max_tool_calls": settings.llm_max_tool_calls,
        "tools": [
            {
                "name": name,
                "description": spec.description,
                "writes": spec.writes,
                "enabled": configs[name].is_enabled if name in configs else True,
                "timeout_ms": configs[name].timeout_ms if name in configs else 5000,
            }
            for name, spec in sorted(TOOL_REGISTRY.items())
        ],
    }
