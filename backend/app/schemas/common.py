"""Response fragments shared across the API."""
from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from app.db.enums import RiskBand

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class RiskBlock(BaseModel):
    score: int | None = None
    band: RiskBand = RiskBand.UNKNOWN
    confidence: float = 0.0
    evidence_coverage: float = 0.0
    scoring_version: str = "v1.0.0"


class EvidenceRef(BaseModel):
    type: str
    id: str
    code: str | None = None


class Page(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None
    has_more: bool = False
    total_estimate: int | None = None


def encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, default=str).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> dict[str, Any] | None:
    if not cursor:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        return json.loads(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, json.JSONDecodeError):
        return None


class TimeWindow(BaseModel):
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None
    model_config = ConfigDict(populate_by_name=True)


class Acknowledgement(BaseModel):
    ok: bool = True
    id: uuid.UUID | None = None
    message: str | None = None
