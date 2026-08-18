"""Registration, login, refresh rotation, logout, profile."""
from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Request, status
from sqlalchemy import select

from app.core.config import settings
from app.core.deps import DB, CurrentUser, client_ip
from app.core.errors import Conflict, Forbidden, Unauthenticated
from app.core.ratelimit import limiter
from app.core.security import (
    create_access_token, create_refresh_token, hash_password, now_utc, sha256, verify_password,
)
from app.db.enums import UserRole
from app.db.models import RefreshToken, User
from app.schemas.auth import (
    ChangePasswordRequest, LoginRequest, RefreshRequest, RegisterRequest, TokenResponse, UserOut,
)
from app.schemas.common import Acknowledgement
from app.services import audit

router = APIRouter(prefix="/auth", tags=["auth"])


async def _issue(db: DB, user: User, request: Request) -> TokenResponse:
    access, expires_in = create_access_token(user.id, user.role.value)
    raw, token_hash, expires_at = create_refresh_token(user.id)
    db.add(
        RefreshToken(
            id=uuid.uuid4(),
            user_id=user.id,
            token_hash=token_hash,
            expires_at=expires_at,
            user_agent=request.headers.get("User-Agent"),
            ip_address=client_ip(request),
            created_at=now_utc(),
        )
    )
    return TokenResponse(
        access_token=access,
        refresh_token=raw,
        expires_in=expires_in,
        user=UserOut.model_validate(user),
    )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterRequest, request: Request, db: DB):
    if not settings.allow_self_register:
        raise Forbidden("Self-registration is disabled on this deployment")
    email = body.email.lower()
    exists = await db.scalar(
        select(User).where((User.email == email) | (User.username == body.username))
    )
    if exists:
        raise Conflict("An account with that email or username already exists")
    user = User(
        id=uuid.uuid4(),
        email=email,
        username=body.username,
        password_hash=hash_password(body.password),
        role=UserRole.VIEWER,
    )
    db.add(user)
    await db.flush()
    tokens = await _issue(db, user, request)
    await audit.record(
        db, action="auth.register", actor_id=user.id, actor_label=email,
        ip_address=client_ip(request), user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return tokens


@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, request: Request, db: DB):
    ip = client_ip(request) or "unknown"
    limiter.check(f"login:{ip}", settings.rate_limit_login_per_min)

    email = body.email.lower()
    user = await db.scalar(select(User).where(User.email == email))

    async def _fail(reason: str):
        await audit.record(
            db, action="auth.login", outcome="failure", actor_label=email,
            ip_address=ip, user_agent=request.headers.get("User-Agent"),
            details={"reason": reason},
        )
        await db.commit()
        # Same message for every failure mode: no account enumeration.
        raise Unauthenticated("Invalid credentials")

    if user is None:
        await _fail("no_such_user")
    if user.locked_until and user.locked_until > now_utc():
        await _fail("locked")
    if not user.is_active:
        await _fail("inactive")
    if not verify_password(body.password, user.password_hash):
        user.failed_logins += 1
        if user.failed_logins >= settings.max_login_failures:
            user.locked_until = now_utc() + timedelta(minutes=settings.lockout_minutes)
            user.failed_logins = 0
        await _fail("bad_password")

    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now_utc()
    tokens = await _issue(db, user, request)
    await audit.record(
        db, action="auth.login", actor_id=user.id, actor_label=email,
        ip_address=ip, user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return tokens


@router.post("/refresh", response_model=TokenResponse)
async def refresh(body: RefreshRequest, request: Request, db: DB):
    token_hash = sha256(body.refresh_token)
    stored = await db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if stored is None or stored.revoked_at is not None or stored.expires_at <= now_utc():
        raise Unauthenticated("Refresh token is invalid, expired or already used")
    user = await db.get(User, stored.user_id)
    if user is None or not user.is_active:
        raise Unauthenticated("User not found or inactive")
    stored.revoked_at = now_utc()  # rotation: one use only
    tokens = await _issue(db, user, request)
    await db.commit()
    return tokens


@router.post("/logout", response_model=Acknowledgement)
async def logout(body: RefreshRequest, request: Request, user: CurrentUser, db: DB):
    stored = await db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == sha256(body.refresh_token))
    )
    if stored and stored.user_id == user.id and stored.revoked_at is None:
        stored.revoked_at = now_utc()
    await audit.record(
        db, action="auth.logout", actor_id=user.id, actor_label=user.email,
        ip_address=client_ip(request),
    )
    await db.commit()
    return Acknowledgement(message="Signed out")


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser):
    return UserOut.model_validate(user)


@router.post("/change-password", response_model=Acknowledgement)
async def change_password(body: ChangePasswordRequest, request: Request, user: CurrentUser, db: DB):
    if not verify_password(body.current_password, user.password_hash):
        await audit.record(
            db, action="auth.change_password", outcome="failure", actor_id=user.id,
            actor_label=user.email, ip_address=client_ip(request),
        )
        await db.commit()
        raise Unauthenticated("Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    # Every existing session is invalidated on a password change.
    for token in await db.scalars(
        select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
    ):
        token.revoked_at = now_utc()
    await audit.record(
        db, action="auth.change_password", actor_id=user.id, actor_label=user.email,
        ip_address=client_ip(request),
    )
    await db.commit()
    return Acknowledgement(message="Password changed; all sessions signed out")
