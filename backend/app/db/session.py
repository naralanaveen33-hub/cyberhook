"""Async engine / session factory."""
from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

# SQLite (used by the unit tests) does not accept pool sizing arguments.
_pool_args = (
    {} if settings.database_url.startswith("sqlite")
    else {"pool_size": settings.db_pool_size, "max_overflow": 5, "pool_pre_ping": True}
)

engine = create_async_engine(settings.database_url, echo=settings.db_echo, **_pool_args)

SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency: one session per request, committed by the caller."""
    async with SessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def session_scope() -> AsyncGenerator[AsyncSession, None]:
    """For background tasks and event subscribers, which have no request scope."""
    async with SessionLocal() as session:
        yield session
