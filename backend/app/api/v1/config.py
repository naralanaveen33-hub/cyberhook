"""Tool configuration and scoring weight management."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, select

from app.core.deps import DB, RequireAdmin, RequireViewer, client_ip
from app.core.errors import Conflict, NotFound, ValidationFailed
from app.db.enums import band_for_score
from app.db.models import ScoringConfig, ToolConfig, UrlFeature, UrlScan
from app.events import Event, EventType, bus
from app.services import audit

router = APIRouter(prefix="/config", tags=["config"])


class ToolPatch(BaseModel):
    is_enabled: bool | None = None
    timeout_ms: int | None = Field(default=None, ge=100, le=60_000)
    rate_limit_per_min: int | None = Field(default=None, ge=1, le=10_000)
    settings: dict | None = None


class ScoringPut(BaseModel):
    version: str = Field(min_length=1, max_length=32)
    weights: dict[str, float]
    thresholds: dict
    activate: bool = True


class ScoringPreview(BaseModel):
    weights: dict[str, float]
    thresholds: dict | None = None
    sample: int = Field(default=50, ge=1, le=500)


@router.get("/tools")
async def list_tool_config(_: RequireAdmin, db: DB):
    from app.agent.tools import TOOL_REGISTRY

    rows = {c.tool_name: c for c in (await db.scalars(select(ToolConfig))).all()}
    return [
        {
            "tool_name": name,
            "description": spec.description,
            "writes": spec.writes,
            "is_enabled": rows[name].is_enabled if name in rows else True,
            "timeout_ms": rows[name].timeout_ms if name in rows else 5000,
            "rate_limit_per_min": rows[name].rate_limit_per_min if name in rows else 60,
            # Provider names only. API keys live in environment variables and are
            # never stored in or returned from this table.
            "settings": rows[name].settings if name in rows else {},
        }
        for name, spec in sorted(TOOL_REGISTRY.items())
    ]


@router.patch("/tools/{tool_name}")
async def patch_tool(tool_name: str, body: ToolPatch, request: Request,
                     admin: RequireAdmin, db: DB):
    from app.agent.tools import TOOL_REGISTRY

    if tool_name not in TOOL_REGISTRY:
        raise NotFound(f"No tool named {tool_name}")
    if body.settings and any("key" in k.lower() or "secret" in k.lower() for k in body.settings):
        raise ValidationFailed("API keys and secrets must be supplied via environment variables")

    row = await db.scalar(select(ToolConfig).where(ToolConfig.tool_name == tool_name))
    if row is None:
        row = ToolConfig(id=uuid.uuid4(), tool_name=tool_name)
        db.add(row)
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(row, key, value)
    row.updated_by = admin.id
    await audit.record(
        db, action="config.tool_update", actor_id=admin.id, actor_label=admin.email,
        target_type="tool_config", ip_address=client_ip(request),
        details={"tool": tool_name, **changes},
    )
    await db.commit()
    return {"tool_name": tool_name, "is_enabled": row.is_enabled, "timeout_ms": row.timeout_ms,
            "rate_limit_per_min": row.rate_limit_per_min, "settings": row.settings}


@router.post("/tools/{tool_name}/test")
async def test_tool(tool_name: str, _: RequireAdmin, db: DB):
    """Dry-run health probe. Calls the tool with a deliberately absent subject."""
    from app.agent.tools import TOOL_REGISTRY

    spec = TOOL_REGISTRY.get(tool_name)
    if spec is None:
        raise NotFound(f"No tool named {tool_name}")
    if spec.writes:
        return {"tool": tool_name, "reachable": True,
                "note": "Write-capable tool; not invoked by the health probe."}
    probe = {"scan_id": str(uuid.uuid4()), "device_id": str(uuid.uuid4()),
             "incident_id": str(uuid.uuid4()), "window": "24h"}
    args = {k: v for k, v in probe.items() if k in spec.input_schema.get("properties", {})}
    try:
        result = await spec.fn(db, **args)
        # NOT_FOUND is the expected answer for a random id: it proves the path works.
        return {"tool": tool_name, "reachable": True,
                "responded": True, "error": result.get("error")}
    except Exception as e:
        return {"tool": tool_name, "reachable": False, "responded": False,
                "error": f"{type(e).__name__}: {e}"}


@router.get("/scoring")
async def get_scoring(_: RequireViewer, db: DB):
    from app.services.scoring.catalog import (
        DEFAULT_THRESHOLDS, SCORING_VERSION, TOTAL_URL_WEIGHT, URL_SIGNALS,
    )

    active = await db.scalar(select(ScoringConfig).where(ScoringConfig.is_active.is_(True)))
    return {
        "version": active.version if active else SCORING_VERSION,
        "weights": active.weights if active else {s.code: s.weight for s in URL_SIGNALS},
        "thresholds": active.thresholds if active else DEFAULT_THRESHOLDS,
        "catalogue": [
            {"code": s.code, "kind": s.kind.value, "source": s.source,
             "default_weight": s.weight, "label": s.label} for s in URL_SIGNALS
        ],
        "total_catalogue_weight": TOTAL_URL_WEIGHT,
    }


@router.get("/scoring/versions")
async def scoring_versions(_: RequireAdmin, db: DB):
    rows = (await db.scalars(
        select(ScoringConfig).order_by(desc(ScoringConfig.created_at))
    )).all()
    return [{"version": r.version, "is_active": r.is_active,
             "created_at": r.created_at.isoformat()} for r in rows]


@router.put("/scoring")
async def put_scoring(body: ScoringPut, request: Request, admin: RequireAdmin, db: DB):
    """Versions are immutable: this creates a new one, it never edits an old one."""
    if await db.scalar(select(ScoringConfig).where(ScoringConfig.version == body.version)):
        raise Conflict(f"Scoring version {body.version} already exists; versions are immutable")
    if any(w < 0 for w in body.weights.values()):
        raise ValidationFailed("Weights must be non-negative")

    config = ScoringConfig(id=uuid.uuid4(), version=body.version, weights=body.weights,
                           thresholds=body.thresholds, is_active=body.activate,
                           updated_by=admin.id)
    if body.activate:
        for existing in (await db.scalars(
            select(ScoringConfig).where(ScoringConfig.is_active.is_(True))
        )).all():
            existing.is_active = False
    db.add(config)
    await audit.record(
        db, action="config.scoring_put", actor_id=admin.id, actor_label=admin.email,
        target_type="scoring_config", target_id=config.id, ip_address=client_ip(request),
        details={"version": body.version, "activated": body.activate},
    )
    await db.commit()
    await bus.publish(Event(EventType.SCORING_CONFIG_CHANGED, {
        "version": body.version, "activated": body.activate,
    }))
    return {"version": config.version, "is_active": config.is_active}


@router.post("/scoring/preview")
async def preview_scoring(body: ScoringPreview, _: RequireAdmin, db: DB):
    """Replays stored features through candidate weights. Writes nothing."""
    from app.services.scoring.engine import score as run_scoring
    from app.services.url_scanner.extractors import Features

    rows = (await db.execute(
        select(UrlScan, UrlFeature).join(UrlFeature, UrlFeature.scan_id == UrlScan.id)
        .order_by(desc(UrlScan.created_at)).limit(body.sample)
    )).all()

    migrations, unchanged = [], 0
    for scan, feature in rows:
        raw = feature.raw_features or {}
        known = {k: v for k, v in raw.items() if k in Features.__dataclass_fields__}
        candidate = run_scoring(Features(**known), weights=body.weights,
                                thresholds=body.thresholds or {})
        if candidate.band == scan.risk_band and candidate.score == (scan.risk_score or 0):
            unchanged += 1
            continue
        migrations.append({
            "scan_id": str(scan.id), "domain": scan.domain,
            "from": {"score": scan.risk_score, "band": scan.risk_band.value},
            "to": {"score": candidate.score, "band": candidate.band.value},
        })

    return {
        "sampled": len(rows),
        "unchanged": unchanged,
        "changed": len(migrations),
        "band_changes": sum(1 for m in migrations if m["from"]["band"] != m["to"]["band"]),
        "migrations": migrations[:50],
        "note": "Preview only. Nothing was written and no stored score was modified.",
    }
