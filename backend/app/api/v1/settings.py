"""Admin settings: users, network authorization, audit log."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Query, Request, Response, status
from sqlalchemy import desc, select

from app.core.config import settings as app_settings
from app.core.deps import DB, RequireAdmin, client_ip
from app.core.errors import Conflict, NotFound, ValidationFailed
from app.core.security import hash_password
from app.db.models import AuditLog, User
from app.schemas.auth import UserCreateRequest, UserOut, UserUpdateRequest
from app.services import audit

router = APIRouter(prefix="/settings", tags=["settings"])


@router.get("")
async def get_settings(_: RequireAdmin):
    """Non-secret runtime settings only. No key, token or password is ever returned."""
    return {
        "environment": app_settings.environment,
        "allow_self_register": app_settings.allow_self_register,
        "retention": {
            "network_events_days": app_settings.retention_network_events_days,
            "traffic_days": app_settings.retention_traffic_days,
            "scans_days": app_settings.retention_scans_days,
        },
        "scanning": {
            "max_redirects": app_settings.scan_max_redirects,
            "connect_timeout": app_settings.scan_connect_timeout,
            "read_timeout": app_settings.scan_read_timeout,
            "max_bytes": app_settings.scan_max_bytes,
        },
        "rate_limits": {
            "default_per_min": app_settings.rate_limit_default_per_min,
            "login_per_min": app_settings.rate_limit_login_per_min,
            "scan_per_min": app_settings.rate_limit_scan_per_min,
        },
        "llm": {"enabled": app_settings.llm_available,
                "model": app_settings.llm_model if app_settings.llm_available else None,
                "max_tool_calls": app_settings.llm_max_tool_calls},
        "monitor": {"authorized_cidrs": app_settings.authorized_cidrs,
                    "stale_after_seconds": app_settings.monitor_heartbeat_stale_seconds},
    }


@router.get("/network")
async def network_settings(_: RequireAdmin, db: DB):
    """Read-only: the authorization scope comes from the environment, not the UI."""
    ack = await db.scalar(
        select(AuditLog).where(AuditLog.action == "monitor.heartbeat")
        .order_by(desc(AuditLog.occurred_at))
    )
    return {
        "authorized_cidrs": app_settings.authorized_cidrs,
        "source": "environment variable AUTHORIZED_CIDRS",
        "editable_via_api": False,
        "note": "Monitoring scope is deliberately not editable from the dashboard. "
                "Change AUTHORIZED_CIDRS and restart to alter it.",
        "last_monitor_ack": None if ack is None else {
            "at": ack.occurred_at.isoformat(), "actor": ack.actor_label,
            "details": ack.details,
        },
    }


@router.get("/users", response_model=list[UserOut])
async def list_users(_: RequireAdmin, db: DB, limit: int = Query(default=100, ge=1, le=500)):
    rows = (await db.scalars(select(User).order_by(User.created_at).limit(limit))).all()
    return [UserOut.model_validate(u) for u in rows]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(body: UserCreateRequest, request: Request, admin: RequireAdmin, db: DB):
    email = body.email.lower()
    if await db.scalar(select(User).where((User.email == email) | (User.username == body.username))):
        raise Conflict("An account with that email or username already exists")
    user = User(id=uuid.uuid4(), email=email, username=body.username,
                password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    await audit.record(
        db, action="user.create", actor_id=admin.id, actor_label=admin.email,
        target_type="user", target_id=user.id, ip_address=client_ip(request),
        details={"role": body.role.value},
    )
    await db.commit()
    return UserOut.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user(user_id: uuid.UUID, body: UserUpdateRequest, request: Request,
                      admin: RequireAdmin, db: DB):
    user = await db.get(User, user_id)
    if user is None:
        raise NotFound(f"No user with id {user_id}")
    if user.id == admin.id and body.is_active is False:
        raise ValidationFailed("You cannot deactivate your own account")
    changes = body.model_dump(exclude_none=True, mode="json")
    for key, value in body.model_dump(exclude_none=True).items():
        setattr(user, key, value)
    await audit.record(
        db, action="user.update", actor_id=admin.id, actor_label=admin.email,
        target_type="user", target_id=user.id, ip_address=client_ip(request), details=changes,
    )
    await db.commit()
    return UserOut.model_validate(user)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def deactivate_user(user_id: uuid.UUID, request: Request, admin: RequireAdmin, db: DB):
    """Soft deactivation: the audit trail must keep resolving the actor."""
    user = await db.get(User, user_id)
    if user is None:
        raise NotFound(f"No user with id {user_id}")
    if user.id == admin.id:
        raise ValidationFailed("You cannot deactivate your own account")
    user.is_active = False
    await audit.record(
        db, action="user.deactivate", actor_id=admin.id, actor_label=admin.email,
        target_type="user", target_id=user.id, ip_address=client_ip(request),
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/audit")
async def audit_log(_: RequireAdmin, db: DB, action: str | None = None,
                    actor_id: uuid.UUID | None = None,
                    from_: datetime | None = Query(default=None, alias="from"),
                    to: datetime | None = None,
                    limit: int = Query(default=100, ge=1, le=500)):
    stmt = select(AuditLog).order_by(desc(AuditLog.occurred_at)).limit(limit)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if from_:
        stmt = stmt.where(AuditLog.occurred_at >= from_)
    if to:
        stmt = stmt.where(AuditLog.occurred_at <= to)
    rows = (await db.scalars(stmt)).all()
    return [{"id": r.id, "occurred_at": r.occurred_at.isoformat(), "actor": r.actor_label,
             "action": r.action, "outcome": r.outcome, "target_type": r.target_type,
             "target_id": str(r.target_id) if r.target_id else None,
             "ip_address": str(r.ip_address) if r.ip_address else None,
             "details": r.details} for r in rows]
