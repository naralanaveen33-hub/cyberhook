"""Idempotent reference-data seeding: scoring weights, tool config, bootstrap admin."""
from __future__ import annotations

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import hash_password
from app.db.enums import UserRole
from app.db.models import ScoringConfig, ToolConfig, User

log = logging.getLogger(__name__)

DEFAULT_TOOLS = [
    "url_analyzer", "domain_info", "reputation", "redirect_analyzer", "network_monitor",
    "device_analyzer", "anomaly_detector", "incident_db", "report_generator",
]


async def seed_all(db: AsyncSession) -> None:
    await _seed_scoring(db)
    await _seed_tools(db)
    await _seed_admin(db)
    await db.commit()


async def _seed_scoring(db: AsyncSession) -> None:
    from app.services.scoring.catalog import DEFAULT_THRESHOLDS, default_weights

    existing = await db.scalar(select(ScoringConfig).where(ScoringConfig.is_active.is_(True)))
    if existing:
        return
    db.add(
        ScoringConfig(
            id=uuid.uuid4(),
            version="v1.0.0",
            is_active=True,
            weights=default_weights(),
            thresholds=DEFAULT_THRESHOLDS,
        )
    )
    log.info("seeded scoring config v1.0.0")


async def _seed_tools(db: AsyncSession) -> None:
    present = set((await db.scalars(select(ToolConfig.tool_name))).all())
    for name in DEFAULT_TOOLS:
        if name not in present:
            db.add(ToolConfig(id=uuid.uuid4(), tool_name=name))
    if missing := [n for n in DEFAULT_TOOLS if n not in present]:
        log.info("seeded tool config", extra={"tools": missing})


async def _seed_admin(db: AsyncSession) -> None:
    if not (settings.bootstrap_admin_email and settings.bootstrap_admin_password):
        return
    email = settings.bootstrap_admin_email.lower()
    if await db.scalar(select(User).where(User.email == email)):
        return
    db.add(
        User(
            id=uuid.uuid4(),
            email=email,
            username=email.split("@")[0][:64],
            password_hash=hash_password(settings.bootstrap_admin_password),
            role=UserRole.ADMIN,
            is_active=True,
        )
    )
    log.info("seeded bootstrap admin", extra={"email": email})
