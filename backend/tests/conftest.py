"""Shared fixtures. Every test runs against a fresh in-memory schema."""
from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("SECRET_KEY", "test-secret-key-at-least-32-bytes-long!!")
os.environ.setdefault("AUTHORIZED_CIDRS", "192.168.50.0/24")
os.environ.setdefault("SERVICE_TOKEN", "test-service-token")
os.environ.setdefault("LLM_ENABLED", "false")
os.environ.setdefault("ALLOW_SELF_REGISTER", "true")

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

import app.db.models  # noqa: F401,E402
from app.db.base import Base  # noqa: E402
from app.db.enums import UserRole  # noqa: E402


@pytest_asyncio.fixture
async def engine(tmp_path):
    # A file-backed database, not ":memory:". SQLite's in-memory mode shares one
    # connection across every session, so an event subscriber committing in its own
    # session would roll back the request session's pending writes — an artifact of
    # the harness that does not exist on PostgreSQL, where each session has its own
    # connection. A file gives every session a real, independent connection.
    eng = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/test.db", poolclass=NullPool)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture
async def session_factory(engine):
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def db(session_factory):
    async with session_factory() as session:
        yield session


@pytest_asyncio.fixture
async def client(session_factory, monkeypatch):
    import app.db.session as db_session
    from app.core.ratelimit import limiter
    from app.db.session import get_db
    from app.events import bus, subscribers
    from app.main import create_app

    monkeypatch.setattr(db_session, "SessionLocal", session_factory)
    # The limiter is process-wide and keyed on client IP; every test shares one.
    limiter.reset()
    bus.reset()
    subscribers.register_all()

    async def override():
        async with session_factory() as session:
            yield session

    application = create_app()
    application.dependency_overrides[get_db] = override
    transport = ASGITransport(app=application, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    # Let fire-and-forget subscribers finish before the engine goes away, or they
    # fail against a closed connection and spray noise across unrelated tests.
    await bus.drain(timeout=2.0)
    bus.reset()


@pytest_asyncio.fixture
async def analyst(client, session_factory):
    """A registered account promoted to analyst."""
    res = await client.post("/api/v1/auth/register", json={
        "email": "analyst@example.com", "username": "analyst",
        "password": "Str0ng-Passw0rd!x",
    })
    assert res.status_code == 201, res.text
    await _promote(session_factory, "analyst@example.com", UserRole.ANALYST)
    login = await client.post("/api/v1/auth/login", json={
        "email": "analyst@example.com", "password": "Str0ng-Passw0rd!x",
    })
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


@pytest_asyncio.fixture
async def admin(client, session_factory):
    res = await client.post("/api/v1/auth/register", json={
        "email": "admin@example.com", "username": "administrator",
        "password": "Str0ng-Passw0rd!x",
    })
    assert res.status_code == 201, res.text
    await _promote(session_factory, "admin@example.com", UserRole.ADMIN)
    login = await client.post("/api/v1/auth/login", json={
        "email": "admin@example.com", "password": "Str0ng-Passw0rd!x",
    })
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


async def _promote(session_factory, email: str, role: UserRole) -> None:
    from sqlalchemy import update

    from app.db.models import User

    async with session_factory() as session:
        await session.execute(update(User).where(User.email == email).values(role=role))
        await session.commit()


@pytest.fixture
def service_headers():
    return {"X-Service-Token": "test-service-token"}


@pytest_asyncio.fixture
async def settle():
    """Wait for the event bus to go quiet.

    Subscribers are fire-and-forget, and they cascade: an anomaly triggers
    correlation, which publishes INCIDENT_CREATED, which triggers alerting. One
    drain only covers the first wave, so drain until nothing new is in flight
    rather than sleeping and hoping.
    """
    import asyncio

    from app.events import bus

    async def _settle(rounds: int = 8) -> None:
        for _ in range(rounds):
            await bus.drain(timeout=5.0)
            await asyncio.sleep(0)
            if not bus._tasks:  # noqa: SLF001 - test-only introspection
                return
        await bus.drain(timeout=5.0)

    return _settle
