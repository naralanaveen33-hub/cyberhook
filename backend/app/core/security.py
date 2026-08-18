"""Password hashing, JWT issuance/verification, signed gateway tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.core.config import settings
from app.core.errors import Unauthenticated

_ph = PasswordHasher()
_ALG = "HS256"


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        _ph.verify(hashed, password)
        return True
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def needs_rehash(hashed: str) -> bool:
    try:
        return _ph.check_needs_rehash(hashed)
    except (InvalidHashError, ValueError):
        return True


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def create_access_token(user_id: uuid.UUID, role: str) -> tuple[str, int]:
    expires_in = settings.access_token_minutes * 60
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "access",
        "jti": uuid.uuid4().hex,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in,
    }
    return jwt.encode(payload, settings.secret_key, algorithm=_ALG), expires_in


def create_refresh_token(user_id: uuid.UUID) -> tuple[str, str, datetime]:
    """Returns (raw_token, sha256_hash, expires_at). Only the hash is stored."""
    raw = secrets.token_urlsafe(48)
    expires = now_utc() + timedelta(days=settings.refresh_token_days)
    return raw, sha256(raw), expires


def decode_token(token: str, expected_type: str = "access") -> dict:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[_ALG])
    except jwt.ExpiredSignatureError as e:
        raise Unauthenticated("Token expired") from e
    except jwt.PyJWTError as e:
        raise Unauthenticated("Invalid token") from e
    if payload.get("type") != expected_type:
        raise Unauthenticated("Wrong token type")
    return payload


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_mac(mac: str) -> str:
    """MAC addresses are never stored in the clear."""
    return hashlib.sha256(f"{mac.strip().lower()}|{settings.mac_hash_salt}".encode()).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


# --- gateway decision tokens -------------------------------------------------
# The PROCEED action must not be forgeable: the interstitial hands the client a
# token bound to the scan id, and only that token authorises the audited decision.

def gateway_token(scan_id: uuid.UUID) -> str:
    issued = int(time.time())
    body = f"{scan_id}:{issued}"
    sig = hmac.new(settings.secret_key.encode(), body.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{issued}.{sig}"


def verify_gateway_token(scan_id: uuid.UUID, token: str) -> bool:
    try:
        issued_s, sig = token.split(".", 1)
        issued = int(issued_s)
    except (ValueError, AttributeError):
        return False
    if time.time() - issued > settings.gateway_token_ttl_seconds:
        return False
    expected = hmac.new(
        settings.secret_key.encode(), f"{scan_id}:{issued}".encode(), hashlib.sha256
    ).hexdigest()[:32]
    return hmac.compare_digest(expected, sig)
