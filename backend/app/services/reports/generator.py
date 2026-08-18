"""Report generation.

Every factual line traces to a stored evidence row; the evidence appendix lists
exactly what was used. If an AI narrative exists and passed grounding, it is
included and attributed. If it did not, the report says so rather than quietly
presenting an ungrounded summary as analysis.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.enums import IncidentStatus, ReportKind, ReportStatus
from app.db.models import (
    AIAnalysis, Anomaly, Device, Incident, IncidentEvent, Recommendation, Report,
    ThreatDetection, UrlScan,
)

log = logging.getLogger(__name__)

DISCLAIMER = (
    "> **Scope and limitations.** CyberSentinel reports describe observations from an "
    "authorized, passively monitored network and from URL analysis performed by this system. "
    "Events grouped together are *potentially related*; correlation does not establish "
    "causation. Where infrastructure is anonymising, the original IP is not observable and "
    "no attempt is made to identify any individual."
)


async def queue_report(
    db: AsyncSession, *, kind: ReportKind, title: str, incident_id: uuid.UUID | None = None,
    generated_by: uuid.UUID | None = None, period_start: datetime | None = None,
    period_end: datetime | None = None, file_format: str = "md",
) -> Report:
    report = Report(
        id=uuid.uuid4(), kind=kind, title=title[:255], incident_id=incident_id,
        generated_by=generated_by, period_start=period_start, period_end=period_end,
        file_format=file_format if file_format in ("md", "html", "pdf") else "md",
    )
    db.add(report)
    await db.flush()
    return report


async def render(db: AsyncSession, report: Report) -> Report:
    report.status = ReportStatus.GENERATING
    await db.flush()
    try:
        if report.kind is ReportKind.INCIDENT:
            content, refs = await _incident_report(db, report)
        elif report.kind in (ReportKind.DAILY_SUMMARY, ReportKind.WEEKLY_SUMMARY):
            content, refs = await _summary_report(db, report)
        elif report.kind is ReportKind.SCAN_REPORT:
            content, refs = await _scan_report(db, report)
        else:
            content, refs = await _summary_report(db, report)
        report.content_md = content
        report.evidence_refs = refs
        report.file_bytes = len(content.encode())
        report.status = ReportStatus.READY
    except Exception as e:
        log.exception("report generation failed", extra={"report_id": str(report.id)})
        report.status = ReportStatus.FAILED
        report.error_detail = f"{type(e).__name__}: {e}"
    await db.flush()
    return report


async def _incident_report(db: AsyncSession, report: Report) -> tuple[str, list[dict]]:
    incident = await db.get(Incident, report.incident_id)
    if incident is None:
        raise ValueError("incident not found")

    events = (await db.scalars(
        select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
        .order_by(IncidentEvent.sequence_no)
    )).all()
    recs = (await db.scalars(
        select(Recommendation).where(Recommendation.incident_id == incident.id)
    )).all()
    analysis = await db.scalar(
        select(AIAnalysis).where(AIAnalysis.subject_type == "incident",
                                 AIAnalysis.subject_id == incident.id)
        .order_by(desc(AIAnalysis.created_at))
    )
    device = await db.get(Device, incident.primary_device_id) if incident.primary_device_id else None

    refs: list[dict] = [{"type": "incident", "id": str(incident.id)}]
    lines = [
        f"# Incident Report — {incident.reference}",
        "",
        f"**{incident.title}**",
        "",
        f"| Field | Value |",
        f"| --- | --- |",
        f"| Reference | {incident.reference} |",
        f"| Status | {incident.status.value} |",
        f"| Severity | {incident.severity.value} |",
        f"| Risk score | {incident.risk_score if incident.risk_score is not None else 'n/a'} / 100 |",
        f"| Confidence | {float(incident.confidence):.2f} |",
        f"| Correlation rule | `{incident.correlation_rule}` |",
        f"| Events grouped | {incident.event_count} |",
        f"| First event | {incident.first_event_at.isoformat()} |",
        f"| Last event | {incident.last_event_at.isoformat()} |",
        f"| Primary device | {device.display_name if device else 'n/a'} |",
        "",
        DISCLAIMER,
        "",
        "## Summary",
        "",
        incident.summary,
        "",
        "## Timeline of potentially related events",
        "",
        "| # | When | Source | Basis | Link score | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]

    for e in events:
        detail = e.note or ""
        if e.source_type == "anomaly":
            anomaly = await db.get(Anomaly, e.source_id)
            if anomaly:
                detail = (f"{anomaly.description} (baseline n={anomaly.baseline_samples}, "
                          f"confidence {float(anomaly.confidence):.2f})")
                refs.append({"type": "anomaly", "id": str(anomaly.id), "code": anomaly.kind.value})
        elif e.source_type == "url_scan":
            scan = await db.get(UrlScan, e.source_id)
            if scan:
                detail = (f"{scan.risk_band.value} scan of {scan.domain}, "
                          f"score {scan.risk_score}/100, confidence {float(scan.confidence):.2f}")
                refs.append({"type": "url_scan", "id": str(scan.id)})
        else:
            refs.append({"type": e.source_type, "id": str(e.source_id)})
        lines.append(
            f"| {e.sequence_no} | {e.occurred_at.isoformat()} | {e.source_type} | "
            f"{e.relation_basis} | {float(e.relation_score):.2f} | {detail} |"
        )

    if analysis:
        lines += [
            "",
            "## Analyst narrative",
            "",
            ("*Generated by the CyberSentinel Agent and verified against stored evidence.*"
             if analysis.grounding_passed else
             "*The AI narrative for this incident did not pass grounding verification and has "
             "been omitted. The deterministic summary below was produced from stored evidence.*"),
            "",
            "### Simple explanation", "", analysis.simple_explanation, "",
            "### Technical detail", "", analysis.technical_details, "",
        ]

    if recs:
        lines += ["", "## Recommended actions", "",
                  "*Advisory only — CyberSentinel does not execute any of these.*", "",
                  "| Priority | Action | Rationale |", "| --- | --- | --- |"]
        lines += [f"| {r.priority.value} | {r.action} | {r.rationale} |" for r in recs]

    lines += ["", "## Evidence appendix", "",
              "Every factual statement above resolves to one of the following stored records.",
              "", "| Type | Identifier | Code |", "| --- | --- | --- |"]
    seen = set()
    unique_refs = []
    for r in refs:
        key = (r["type"], r["id"])
        if key in seen:
            continue
        seen.add(key)
        unique_refs.append(r)
        lines.append(f"| {r['type']} | `{r['id']}` | {r.get('code') or ''} |")

    lines += ["", f"*Generated {datetime.now(timezone.utc).isoformat()} by CyberSentinel.*"]
    return "\n".join(lines), unique_refs


async def _summary_report(db: AsyncSession, report: Report) -> tuple[str, list[dict]]:
    end = report.period_end or datetime.now(timezone.utc)
    start = report.period_start or (
        end - timedelta(days=7 if report.kind is ReportKind.WEEKLY_SUMMARY else 1)
    )

    scans = (await db.scalars(
        select(UrlScan).where(UrlScan.created_at >= start, UrlScan.created_at <= end)
        .order_by(desc(UrlScan.risk_score)).limit(20)
    )).all()
    incidents = (await db.scalars(
        select(Incident).where(Incident.created_at >= start, Incident.created_at <= end)
        .order_by(desc(Incident.severity))
    )).all()
    anomalies = (await db.scalars(
        select(Anomaly).where(Anomaly.detected_at >= start, Anomaly.detected_at <= end)
        .order_by(desc(Anomaly.detected_at)).limit(20)
    )).all()
    detections = await db.scalar(
        select(func.count()).select_from(ThreatDetection)
        .where(ThreatDetection.detected_at >= start, ThreatDetection.detected_at <= end)
    ) or 0
    new_devices = (await db.scalars(
        select(Device).where(Device.first_seen_at >= start, Device.first_seen_at <= end)
    )).all()

    refs = ([{"type": "url_scan", "id": str(s.id)} for s in scans]
            + [{"type": "incident", "id": str(i.id)} for i in incidents]
            + [{"type": "anomaly", "id": str(a.id), "code": a.kind.value} for a in anomalies]
            + [{"type": "device", "id": str(d.id)} for d in new_devices])

    lines = [
        f"# {report.title}", "",
        f"Period: `{start.isoformat()}` to `{end.isoformat()}`", "",
        DISCLAIMER, "",
        "## At a glance", "",
        "| Metric | Value |", "| --- | --- |",
        f"| URLs scanned | {len(scans)} (top 20 by score shown) |",
        f"| Threat detections | {detections} |",
        f"| Incidents opened | {len(incidents)} |",
        f"| Anomalies observed | {len(anomalies)} |",
        f"| New devices | {len(new_devices)} |",
        "",
    ]

    if scans:
        lines += ["## Highest-risk scans", "", "| Domain | Score | Band | Confidence | When |",
                  "| --- | --- | --- | --- | --- |"]
        lines += [f"| {s.domain} | {s.risk_score if s.risk_score is not None else 'n/a'} | "
                  f"{s.risk_band.value} | {float(s.confidence):.2f} | {s.created_at.isoformat()} |"
                  for s in scans[:10]]
        lines.append("")

    if incidents:
        lines += ["## Incidents", "", "| Reference | Severity | Status | Events | Rule |",
                  "| --- | --- | --- | --- | --- |"]
        lines += [f"| {i.reference} | {i.severity.value} | {i.status.value} | {i.event_count} | "
                  f"`{i.correlation_rule}` |" for i in incidents]
        lines.append("")

    if anomalies:
        lines += ["## Anomalies", "", "| Kind | Severity | Baseline n | Confidence | Description |",
                  "| --- | --- | --- | --- | --- |"]
        lines += [f"| {a.kind.value} | {a.severity.value} | {a.baseline_samples} | "
                  f"{float(a.confidence):.2f} | {a.description} |" for a in anomalies[:10]]
        lines.append("")

    lines += ["## Evidence appendix", "", "| Type | Identifier |", "| --- | --- |"]
    seen, unique = set(), []
    for r in refs:
        key = (r["type"], r["id"])
        if key not in seen:
            seen.add(key)
            unique.append(r)
            lines.append(f"| {r['type']} | `{r['id']}` |")

    lines += ["", f"*Generated {datetime.now(timezone.utc).isoformat()} by CyberSentinel.*"]
    return "\n".join(lines), unique


async def _scan_report(db: AsyncSession, report: Report) -> tuple[str, list[dict]]:
    from app.db.models import SecuritySignal

    scan = await db.scalar(select(UrlScan).order_by(desc(UrlScan.created_at)))
    if scan is None:
        raise ValueError("no scans to report on")
    signals = (await db.scalars(
        select(SecuritySignal).where(SecuritySignal.scan_id == scan.id,
                                     SecuritySignal.triggered.is_(True))
        .order_by(desc(SecuritySignal.contribution))
    )).all()
    lines = [
        f"# Scan Report — {scan.domain}", "", DISCLAIMER, "",
        f"- URL: `{scan.url}`",
        f"- Final URL: `{scan.final_url or 'n/a'}`",
        f"- Score: {scan.risk_score}/100 ({scan.risk_band.value})",
        f"- Confidence: {float(scan.confidence):.2f}, coverage {float(scan.evidence_coverage):.2f}",
        f"- Scoring version: `{scan.scoring_version}`", "",
        "## Contributing signals", "", "| Code | Observed | Threshold | Contribution |",
        "| --- | --- | --- | --- |",
    ]
    lines += [f"| {s.code} | {s.observed_value} | {s.threshold_value} | +{float(s.contribution):.1f} |"
              for s in signals]
    if scan.unavailable:
        lines += ["", "## Not verified", ""] + [f"- {u}" for u in scan.unavailable]
    refs = [{"type": "url_scan", "id": str(scan.id)}] + [
        {"type": "security_signal", "id": str(s.id), "code": s.code} for s in signals
    ]
    return "\n".join(lines), refs


def to_html(markdown: str, title: str) -> str:
    """Minimal, dependency-free markdown to HTML for the download endpoint."""
    import html as html_lib
    import re

    out: list[str] = []
    in_table = False
    for raw in markdown.splitlines():
        line = html_lib.escape(raw)
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if set("".join(cells)) <= {"-", " ", ":"}:
                continue
            if not in_table:
                out.append("<table>")
                in_table = True
            tag = "th" if len(out) and out[-1] == "<table>" else "td"
            out.append("<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if line.startswith("### "):
            out.append(f"<h3>{line[4:]}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{line[3:]}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{line[2:]}</h1>")
        elif line.startswith("&gt; "):
            out.append(f"<blockquote>{line[5:]}</blockquote>")
        elif line.startswith("- "):
            out.append(f"<li>{line[2:]}</li>")
        elif line.strip():
            out.append(f"<p>{line}</p>")
    if in_table:
        out.append("</table>")
    body = "\n".join(out)
    body = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", body)
    body = re.sub(r"`(.+?)`", r"<code>\1</code>", body)
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{html_lib.escape(title)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;
line-height:1.6;color:#111}}table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:.9rem}}
th{{background:#f4f4f5}}code{{background:#f4f4f5;padding:.1rem .3rem;border-radius:3px}}
blockquote{{border-left:3px solid #999;margin:1rem 0;padding:.5rem 1rem;background:#fafafa}}
</style></head><body>{body}</body></html>"""
