"""Agent runner: prefetch -> bounded tool loop -> grounding guard -> persist.

The invariant across every failure path in here: the user always sees the
deterministic verdict. The AI layer degrades to a templated summary, never to
invention.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent import guard
from app.agent.prompts import FALLBACK_NOTE, PREFETCH, PROMPT_VERSION, ROUTES, SYSTEM_PROMPT, user_prompt
from app.agent.tools import TOOL_REGISTRY
from app.core.config import settings
from app.db.enums import AnalysisKind, RiskBand
from app.db.models import AIAnalysis, Device, Incident, ToolConfig, UrlScan
from app.events import Event, EventType, bus

log = logging.getLogger(__name__)

SUBJECT_KIND = {
    "url_scan": (AnalysisKind.URL_EXPLANATION, "URL_EXPLANATION"),
    "device": (AnalysisKind.DEVICE_ASSESSMENT, "DEVICE_ASSESSMENT"),
    "incident": (AnalysisKind.INCIDENT_INVESTIGATION, "INCIDENT_INVESTIGATION"),
}

_ID_ARG = {"url_scan": "scan_id", "device": "device_id", "incident": "incident_id"}


def uncertainty_level(confidence: float, coverage: float) -> str:
    """Derived, never authored by the model."""
    if confidence >= 0.75 and coverage >= 0.8:
        return "low"
    if confidence < 0.5 or coverage < 0.5:
        return "high"
    return "moderate"


async def _enabled_tools(db: AsyncSession, allowed: list[str]) -> tuple[list[str], list[str]]:
    rows = {c.tool_name: c for c in (await db.scalars(select(ToolConfig))).all()}
    enabled = [t for t in allowed if rows.get(t) is None or rows[t].is_enabled]
    disabled = [t for t in allowed if t not in enabled]
    return enabled, disabled


async def _call_tool(db: AsyncSession, name: str, args: dict, trace: list[dict]) -> dict:
    spec = TOOL_REGISTRY.get(name)
    started = time.perf_counter()
    if spec is None:
        out = {"ok": False, "tool": name, "error": "UNKNOWN_TOOL", "message": f"No tool named {name}"}
    else:
        try:
            out = await spec.fn(db, **args)
        except TypeError as e:
            out = {"ok": False, "tool": name, "error": "BAD_ARGS", "message": str(e)}
        except Exception as e:
            log.exception("tool failed", extra={"tool": name})
            out = {"ok": False, "tool": name, "error": "TOOL_ERROR", "message": type(e).__name__}
    trace.append({
        "tool": name, "args": args, "duration_ms": int((time.perf_counter() - started) * 1000),
        "ok": bool(out.get("ok")),
        "error": out.get("error"),
    })
    return out


async def _subject_context(db: AsyncSession, subject_type: str, subject_id: uuid.UUID) -> dict:
    """Confidence/coverage/anonymiser flags come from the deterministic layer."""
    if subject_type == "url_scan":
        scan = await db.get(UrlScan, subject_id)
        if scan is None:
            return {}
        from app.db.models import UrlFeature

        feat = await db.scalar(select(UrlFeature).where(UrlFeature.scan_id == scan.id))
        return {
            "confidence": float(scan.confidence),
            "coverage": float(scan.evidence_coverage),
            "anonymiser": bool(feat.is_known_anonymiser) if feat else False,
            "band": scan.risk_band,
            "score": scan.risk_score,
            "label": scan.domain,
        }
    if subject_type == "device":
        device = await db.get(Device, subject_id)
        if device is None:
            return {}
        return {"confidence": float(device.risk_confidence), "coverage": 1.0, "anonymiser": False,
                "band": device.risk_band, "score": device.risk_score, "label": device.display_name}
    incident = await db.get(Incident, subject_id)
    if incident is None:
        return {}
    return {"confidence": float(incident.confidence), "coverage": 1.0, "anonymiser": False,
            "band": None, "score": incident.risk_score, "label": incident.reference}


async def analyse(
    db: AsyncSession,
    subject_type: str,
    subject_id: uuid.UUID,
    *,
    requested_by: uuid.UUID | None = None,
    question: str | None = None,
) -> AIAnalysis:
    started = time.perf_counter()
    kind, route_name = SUBJECT_KIND.get(subject_type, (AnalysisKind.SECURITY_STORY, "SECURITY_STORY"))
    ctx = await _subject_context(db, subject_type, subject_id)
    allowed = ROUTES[route_name]
    enabled, disabled = await _enabled_tools(db, allowed)

    trace: list[dict] = []
    evidence: dict[str, Any] = {}
    unavailable: list[str] = [f"tool_disabled:{t}" for t in disabled]

    id_arg = _ID_ARG.get(subject_type, "scan_id")
    for tool_name, extra in PREFETCH.get(subject_type, []):
        if tool_name not in enabled:
            continue
        out = await _call_tool(db, tool_name, {id_arg: str(subject_id), **extra}, trace)
        evidence[tool_name] = out
        unavailable += out.get("unavailable") or []

    coverage = float(ctx.get("coverage", 0.0))
    level = uncertainty_level(float(ctx.get("confidence", 0.0)), coverage)

    if not settings.llm_available:
        return await _persist_fallback(
            db, kind, subject_type, subject_id, evidence, trace, unavailable, level, ctx,
            requested_by, "LLM is not configured on this deployment", started,
        )

    try:
        output, tokens = await _run_model(db, subject_type, subject_id, evidence, level,
                                          enabled, question, trace, id_arg)
    except Exception as e:
        log.exception("agent model call failed")
        return await _persist_fallback(
            db, kind, subject_type, subject_id, evidence, trace, unavailable, level, ctx,
            requested_by, f"model call failed: {type(e).__name__}", started,
        )

    verdict = guard.verify(output, evidence, coverage=coverage,
                           anonymiser=bool(ctx.get("anonymiser")))
    if not verdict.passed:
        log.warning("grounding failed, one repair attempt", extra={"violations": verdict.violations})
        try:
            output, tokens2 = await _run_model(
                db, subject_type, subject_id, evidence, level, enabled, question, trace, id_arg,
                repair=verdict.violations,
            )
            tokens = (tokens[0] + tokens2[0], tokens[1] + tokens2[1])
            verdict = guard.verify(output, evidence, coverage=coverage,
                                   anonymiser=bool(ctx.get("anonymiser")))
        except Exception:
            log.exception("repair turn failed")

    if not verdict.passed:
        return await _persist_fallback(
            db, kind, subject_type, subject_id, evidence, trace, unavailable, level, ctx,
            requested_by, verdict.notes, started,
        )

    analysis = AIAnalysis(
        id=uuid.uuid4(),
        kind=kind,
        subject_type=subject_type,
        subject_id=subject_id,
        requested_by=requested_by,
        simple_explanation=output["simple_explanation"],
        technical_details=output["technical_details"],
        evidence_refs=output.get("evidence_refs") or [],
        evidence_snapshot=evidence,
        tool_calls=trace,
        unavailable=sorted(set(unavailable + (output.get("unavailable") or []))),
        model_name=settings.llm_model,
        prompt_version=PROMPT_VERSION,
        grounding_passed=True,
        grounding_notes=verdict.notes or None,
        uncertainty_level=level,
        input_tokens=tokens[0],
        output_tokens=tokens[1],
        duration_ms=int((time.perf_counter() - started) * 1000),
        created_at=datetime.now(timezone.utc),
    )
    db.add(analysis)
    await db.flush()
    await bus.publish(Event(EventType.AI_ANALYSIS_READY, {
        "analysis_id": str(analysis.id), "subject_type": subject_type,
        "subject_id": str(subject_id), "kind": kind.value, "grounding_passed": True,
    }))
    return analysis


async def _run_model(db, subject_type, subject_id, evidence, level, enabled, question, trace,
                     id_arg, repair: list[str] | None = None) -> tuple[dict, tuple[int, int]]:
    """Bounded tool loop, provider-neutral.

    The conversation is built once in a normalised shape; whichever backend is
    configured translates it to its own wire format. Anthropic and any
    OpenAI-compatible endpoint (OpenRouter and friends) behave identically here.
    """
    from app.agent.llm import LLMError, build_client

    client = build_client()
    tools = [TOOL_REGISTRY[t].anthropic_schema() for t in enabled if t in TOOL_REGISTRY]

    content = user_prompt(subject_type, str(subject_id), evidence, level, enabled, question)
    if repair:
        content += (
            "\n\nYOUR PREVIOUS RESPONSE WAS REJECTED. Fix every violation and reply again:\n- "
            + "\n- ".join(repair)
        )
    messages: list[dict] = [{"role": "user", "content": content}]
    in_tokens = out_tokens = 0
    json_retries = 1

    for _ in range(settings.llm_max_tool_calls + 1):
        response = await client.complete(
            system=SYSTEM_PROMPT, messages=messages, tools=tools,
            max_tokens=settings.llm_max_tokens,
        )
        in_tokens += response.input_tokens
        out_tokens += response.output_tokens

        if not response.wants_tools:
            if not response.text:
                raise LLMError("model returned neither tool calls nor text")
            try:
                return _parse_json(response.text), (in_tokens, out_tokens)
            except ValueError as exc:
                if json_retries <= 0:
                    raise LLMError(f"model did not return parseable JSON: {exc}") from exc
                json_retries -= 1
                log.warning("model returned unparseable JSON, asking again",
                            extra={"error": str(exc)})
                messages.append({"role": "assistant", "content": response.text})
                messages.append({"role": "user", "content": (
                    "That was not valid JSON"
                    + (" (it looks truncated)." if response.truncated else ".")
                    + " Reply with ONLY the JSON object, no prose and no code fence."
                    + " Keep technical_details concise enough to finish inside the token limit."
                )})
                continue

        if len(trace) >= settings.llm_max_tool_calls:
            messages.append({"role": "assistant", "content": response.text,
                             "tool_calls": response.tool_calls})
            for call in response.tool_calls:
                messages.append({
                    "role": "tool", "tool_call_id": call.id, "name": call.name,
                    "content": json.dumps({"ok": False, "error": "BUDGET_EXHAUSTED",
                                           "message": "Answer now from the evidence you have."}),
                })
            continue

        messages.append({"role": "assistant", "content": response.text,
                         "tool_calls": response.tool_calls})

        for call in response.tool_calls:
            if call.name not in enabled:
                out = {"ok": False, "tool": call.name, "error": "TOOL_NOT_PERMITTED",
                       "message": f"{call.name} is not available for this subject"}
                trace.append({"tool": call.name, "args": call.arguments, "duration_ms": 0,
                              "ok": False, "error": "TOOL_NOT_PERMITTED"})
            else:
                args = dict(call.arguments)
                # Only fill in the subject id for tools that actually accept it.
                # Injecting it blindly makes every other tool raise BAD_ARGS.
                accepted = TOOL_REGISTRY[call.name].input_schema.get("properties", {})
                if id_arg in accepted:
                    args.setdefault(id_arg, str(subject_id))
                args = {k: v for k, v in args.items() if k in accepted}
                out = await _call_tool(db, call.name, args, trace)
            evidence[f"{call.name}:{call.id[:8]}"] = out
            messages.append({
                "role": "tool", "tool_call_id": call.id, "name": call.name,
                "content": json.dumps(out, default=str)[:60_000],
            })

    raise LLMError("tool loop did not converge")


def _parse_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1]
        text = text.removeprefix("json").strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("model returned no JSON object")
    return json.loads(text[start : end + 1])


async def _persist_fallback(db, kind, subject_type, subject_id, evidence, trace, unavailable,
                            level, ctx, requested_by, reason, started) -> AIAnalysis:
    """Templated rendering of the same evidence. Clearly labelled, never AI-attributed."""
    simple, technical = _render_fallback(subject_type, evidence, ctx)
    analysis = AIAnalysis(
        id=uuid.uuid4(),
        kind=kind,
        subject_type=subject_type,
        subject_id=subject_id,
        requested_by=requested_by,
        simple_explanation=simple,
        technical_details=technical,
        evidence_refs=_refs_from(evidence),
        evidence_snapshot=evidence,
        tool_calls=trace,
        unavailable=sorted(set(unavailable)),
        model_name="deterministic-fallback",
        prompt_version=PROMPT_VERSION,
        grounding_passed=False,
        grounding_notes=reason,
        is_fallback=True,
        uncertainty_level=level,
        duration_ms=int((time.perf_counter() - started) * 1000),
        created_at=datetime.now(timezone.utc),
    )
    db.add(analysis)
    await db.flush()
    await bus.publish(Event(EventType.AI_ANALYSIS_FAILED, {
        "analysis_id": str(analysis.id), "subject_type": subject_type,
        "subject_id": str(subject_id), "reason": reason[:200], "fallback": True,
    }))
    return analysis


def _refs_from(evidence: dict) -> list[dict]:
    refs: list[dict] = []
    for payload in evidence.values():
        if isinstance(payload, dict):
            refs += payload.get("evidence_refs") or []
    seen, unique = set(), []
    for r in refs:
        key = (r.get("type"), r.get("id"))
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique[:50]


def _render_fallback(subject_type: str, evidence: dict, ctx: dict) -> tuple[str, str]:
    band = ctx.get("band")
    score = ctx.get("score")
    label = ctx.get("label", "the subject")

    # "Evidence" that consists entirely of failed tool calls is not evidence.
    usable = [
        payload for payload in evidence.values()
        if isinstance(payload, dict) and payload.get("ok") and payload.get("data")
    ]
    if not evidence or not usable:
        reasons = sorted({
            str(p.get("error")) for p in evidence.values()
            if isinstance(p, dict) and not p.get("ok") and p.get("error")
        })
        detail = f" Tool results: {', '.join(reasons)}." if reasons else ""
        return (
            "Insufficient evidence to assess. No usable records were retrievable for this subject.",
            f"{FALLBACK_NOTE}\n\nNo usable evidence records were retrievable.{detail}",
        )

    lines = [FALLBACK_NOTE, ""]
    if band is not None and band is not RiskBand.UNKNOWN:
        lines.append(f"Risk {score}/100 ({band.value}), confidence {ctx.get('confidence')}, "
                     f"coverage {ctx.get('coverage')}.")
    elif band is RiskBand.UNKNOWN:
        lines.append("Band: UNKNOWN — evidence coverage was below the threshold required to "
                     "assert a risk band.")

    analyzer = evidence.get("url_analyzer") or evidence.get("device_analyzer") or {}
    data = (analyzer or {}).get("data") or {}
    for sig in (data.get("signals") or [])[:8]:
        if sig.get("triggered"):
            lines.append(f"• {sig['code']} — {sig['label']} (+{sig['contribution']}) "
                         f"[security_signal:{sig['id']}]")
    for driver in (data.get("risk_drivers") or [])[:8]:
        lines.append(f"• {driver['code']} — {driver['label']} (+{driver['contribution']}) "
                     f"[security_signal:{driver['id']}]")

    # Incidents get the chain itself. Without an LLM this is the only narrative the
    # operator ever sees, so it has to carry the actual content, not a placeholder.
    incident_payload = (evidence.get("incident_db") or {}).get("data") or {}
    incident = incident_payload.get("incident") or {}
    incident_events = incident_payload.get("events") or []
    if incident:
        lines.append("")
        lines.append(f"{incident.get('reference')} — {incident.get('title')} "
                     f"[incident:{incident.get('id')}]")
        lines.append(f"Severity {incident.get('severity')}, score {incident.get('risk_score')}, "
                     f"confidence {incident.get('confidence')}, "
                     f"rule {incident.get('correlation_rule')}.")
        if incident_payload.get("causality_note"):
            lines.append(incident_payload["causality_note"])
        lines.append("")
        lines.append(f"{len(incident_events)} potentially related event(s):")
        for event in incident_events:
            when = str(event.get("occurred_at", ""))[11:19]
            detail = event.get("note") or event.get("source_type", "")
            lines.append(
                f"• #{event.get('sequence_no')} {when} {event.get('source_type')} — {detail} "
                f"(basis {event.get('relation_basis')}, link {event.get('relation_score')}) "
                f"[{event.get('source_type')}:{event.get('source_id')}]"
            )

    anomalies = ((evidence.get("anomaly_detector") or {}).get("data") or {}).get("anomalies") or []
    for anomaly in anomalies[:6]:
        lines.append(f"• {anomaly['kind']} ({anomaly['severity']}) — {anomaly['description']}, "
                     f"baseline n={anomaly['baseline_samples']}, "
                     f"confidence {anomaly['confidence']} [anomaly:{anomaly['id']}]")

    if incident:
        simple = (
            f"{incident.get('reference')}: {incident.get('title')}. "
            f"{len(incident_events)} events were grouped as potentially related "
            f"(rule {incident.get('correlation_rule')}, severity {incident.get('severity')}). "
            "Correlation does not establish causation — review the chain below before acting."
        )
    else:
        simple = (
            f"An automated summary for {label} is shown below. "
            + (
                f"The deterministic scoring engine rated this {band.value.lower()} risk."
                if band is not None and band is not RiskBand.UNKNOWN
                else "There was not enough evidence to assess the risk level."
            )
            + " Review the technical detail, or ask an analyst, before acting."
        )
    return simple, "\n".join(lines)


async def explain_scan_background(scan_id: uuid.UUID, user_id: uuid.UUID | None = None) -> None:
    """Background enrichment after a scan. Never blocks the scan response."""
    from app.db.session import SessionLocal

    try:
        async with SessionLocal() as db:
            await analyse(db, "url_scan", scan_id, requested_by=user_id)
            await db.commit()
    except Exception:
        log.exception("background explanation failed", extra={"scan_id": str(scan_id)})
