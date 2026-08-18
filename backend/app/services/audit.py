"""Append-only audit trail."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import correlation_id_ctx, request_id_ctx
from app.db.models import AuditLog

log = logging.getLogger(__name__)

_SENSITIVE = {"password", "new_password", "current_password", "token", "refresh_token", "secret", "api_key"}


def _scrub(details: dict) -> dict:
    return {k: ("[redacted]" if k.lower() in _SENSITIVE else v) for k, v in (details or {}).items()}


async def record(
    db: AsyncSession,
    *,
    action: str,
    outcome: str = "success",
    actor_id: uuid.UUID | None = None,
    actor_label: str = "anonymous",
    target_type: str | None = None,
    target_id: uuid.UUID | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict | None = None,
) -> None:
    """Never raises, and never poisons the caller's transaction.

    On PostgreSQL the write happens inside a SAVEPOINT, so a failing audit row
    rolls back only itself and the action being audited still commits. SQLite's
    DBAPI does not emit its own BEGIN, which makes SAVEPOINT unreliable there, so
    the test backend falls back to a plain insert.
    """
    nested = None
    try:
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            nested = await db.begin_nested()
        def _uuid(v):
            try:
                return uuid.UUID(v) if v else None
            except (ValueError, AttributeError, TypeError):
                return None

        db.add(
            AuditLog(
                occurred_at=datetime.now(timezone.utc),
                actor_id=actor_id,
                actor_label=actor_label[:128],
                action=action[:64],
                target_type=target_type,
                target_id=target_id,
                outcome=outcome,
                ip_address=ip_address,
                user_agent=(user_agent or "")[:1000] or None,
                request_id=_uuid(request_id_ctx.get()),
                correlation_id=_uuid(correlation_id_ctx.get()),
                details=_scrub(details or {}),
            )
        )
        await db.flush()
        if nested is not None:
            await nested.commit()
    except Exception:
        log.exception("audit write failed", extra={"action": action})
        if nested is not None:
            try:
                await nested.rollback()
            except Exception:
                pass
