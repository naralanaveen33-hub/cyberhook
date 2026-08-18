from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.db.enums import UserRole
from app.schemas.common import ORMModel

PASSWORD_MIN = 12


def _validate_password(v: str) -> str:
    if len(v) < PASSWORD_MIN:
        raise ValueError(f"password must be at least {PASSWORD_MIN} characters")
    classes = sum(
        [any(c.islower() for c in v), any(c.isupper() for c in v),
         any(c.isdigit() for c in v), any(not c.isalnum() for c in v)]
    )
    if classes < 3:
        raise ValueError("password must mix lower, upper, digit and symbol (at least 3 of 4)")
    return v


class RegisterRequest(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str

    _pw = field_validator("password")(_validate_password)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=512)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

    _pw = field_validator("new_password")(_validate_password)


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    username: str
    role: UserRole
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class UserCreateRequest(RegisterRequest):
    role: UserRole = UserRole.VIEWER


class UserUpdateRequest(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None
