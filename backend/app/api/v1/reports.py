"""Report queue, retrieval and download."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select

from app.core.deps import DB, RequireAdmin, RequireAnalyst, RequireViewer, client_ip
from app.core.errors import Conflict, NotFound
from app.db.enums import ReportKind, ReportStatus
from app.db.models import Report
from app.schemas.common import ORMModel
from app.services import audit
from app.services.reports.generator import queue_report, render, to_html

router = APIRouter(prefix="/reports", tags=["reports"])


class ReportRequest(BaseModel):
    kind: ReportKind
    title: str | None = Field(default=None, max_length=255)
    incident_id: uuid.UUID | None = None
    period_start: datetime | None = None
    period_end: datetime | None = None
    format: str = "md"


class ReportOut(ORMModel):
    id: uuid.UUID
    kind: ReportKind
    status: ReportStatus
    title: str
    incident_id: uuid.UUID | None
    period_start: datetime | None
    period_end: datetime | None
    file_format: str | None
    file_bytes: int | None
    error_detail: str | None
    created_at: datetime


@router.get("", response_model=list[ReportOut])
async def list_reports(_: RequireViewer, db: DB, kind: ReportKind | None = None,
                       report_status: ReportStatus | None = Query(default=None, alias="status"),
                       limit: int = Query(default=50, ge=1, le=200)):
    stmt = select(Report).order_by(desc(Report.created_at)).limit(limit)
    if kind:
        stmt = stmt.where(Report.kind == kind)
    if report_status:
        stmt = stmt.where(Report.status == report_status)
    return [ReportOut.model_validate(r) for r in (await db.scalars(stmt)).all()]


@router.post("", response_model=ReportOut, status_code=status.HTTP_202_ACCEPTED)
async def create_report(body: ReportRequest, request: Request, user: RequireAnalyst, db: DB):
    title = body.title or f"{body.kind.value.replace('_', ' ').title()}"
    report = await queue_report(
        db, kind=body.kind, title=title, incident_id=body.incident_id, generated_by=user.id,
        period_start=body.period_start, period_end=body.period_end, file_format=body.format,
    )
    # Rendered inline: reports are small, and a synchronous render means the client
    # never polls a queue that might silently fail.
    await render(db, report)
    await audit.record(
        db, action="report.create", actor_id=user.id, actor_label=user.email,
        target_type="report", target_id=report.id, ip_address=client_ip(request),
        details={"kind": body.kind.value, "status": report.status.value},
    )
    await db.commit()
    return ReportOut.model_validate(report)


@router.get("/{report_id}")
async def get_report(report_id: uuid.UUID, _: RequireViewer, db: DB):
    report = await db.get(Report, report_id)
    if report is None:
        raise NotFound(f"No report with id {report_id}")
    return {**ReportOut.model_validate(report).model_dump(mode="json"),
            "content_md": report.content_md, "evidence_refs": report.evidence_refs}


@router.get("/{report_id}/download")
async def download(report_id: uuid.UUID, request: Request, user: RequireViewer, db: DB,
                   fmt: str = Query(default="md", alias="format")):
    report = await db.get(Report, report_id)
    if report is None:
        raise NotFound(f"No report with id {report_id}")
    if report.status is not ReportStatus.READY or not report.content_md:
        raise Conflict(f"Report is {report.status.value}, not ready for download")

    await audit.record(
        db, action="report.download", actor_id=user.id, actor_label=user.email,
        target_type="report", target_id=report.id, ip_address=client_ip(request),
        details={"format": fmt},
    )
    await db.commit()

    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in report.title)[:60]
    if fmt == "html":
        return Response(
            content=to_html(report.content_md, report.title),
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="{safe}.html"'},
        )
    return Response(
        content=report.content_md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{safe}.md"'},
    )


@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_report(report_id: uuid.UUID, request: Request, user: RequireAdmin, db: DB):
    report = await db.get(Report, report_id)
    if report is None:
        raise NotFound(f"No report with id {report_id}")
    await db.delete(report)
    await audit.record(
        db, action="report.delete", actor_id=user.id, actor_label=user.email,
        target_type="report", target_id=report_id, ip_address=client_ip(request),
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
