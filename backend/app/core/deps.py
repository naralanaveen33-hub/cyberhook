"""FastAPI dependencies: current user, role gates, service-token guard."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import Forbidden, Unauthenticated
from app.core.security import constant_time_equals, decode_token
from app.db.enums import UserRole
from app.db.models import User
from app.db.session import get_db

_bearer = HTTPBearer(auto_error=False)
DB = Annotated[AsyncSession, Depends(get_db)]


async def current_user(
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: DB,
) -> User:
    if creds is None:
        raise Unauthenticated("Missing bearer token")
    payload = decode_token(creds.credentials, "access")
    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError) as e:
        raise Unauthenticated("Malformed token subject") from e
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise Unauthenticated("User not found or inactive")
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def require_role(minimum: UserRole):
    """Role gate. `analyst` also admits `admin` — ranks, not equality."""

    async def _gate(user: CurrentUser) -> User:
        if UserRole(user.role).rank < minimum.rank:
            raise Forbidden(f"Requires role '{minimum.value}' or higher")
        return user

    return _gate


RequireViewer = Annotated[User, Depends(require_role(UserRole.VIEWER))]
RequireAnalyst = Annotated[User, Depends(require_role(UserRole.ANALYST))]
RequireAdmin = Annotated[User, Depends(require_role(UserRole.ADMIN))]


async def require_service_token(x_service_token: Annotated[str | None, Header()] = None) -> None:
    """Guards the internal monitor API. Separate credential from user JWTs."""
    if not x_service_token or not constant_time_equals(x_service_token, settings.service_token):
        raise Unauthenticated("Invalid service token")


def client_ip(request: Request) -> str | None:
    fwd = request.headers.get("X-Forwarded-For")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None
