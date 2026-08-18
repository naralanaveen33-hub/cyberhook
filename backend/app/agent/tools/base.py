"""Tool envelope, registry and dispatch guarantees."""
from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

log = logging.getLogger(__name__)

ToolFn = Callable[..., Awaitable[dict]]


@dataclass(slots=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict
    fn: ToolFn
    writes: bool = False

    def anthropic_schema(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema}


TOOL_REGISTRY: dict[str, ToolSpec] = {}


def tool(name: str, description: str, input_schema: dict, *, writes: bool = False):
    def _register(fn: ToolFn) -> ToolFn:
        TOOL_REGISTRY[name] = ToolSpec(name, description, input_schema, fn, writes)
        return fn

    return _register


def envelope(
    name: str,
    data: dict | None,
    *,
    evidence_refs: list[dict] | None = None,
    coverage: float = 1.0,
    unavailable: list[str] | None = None,
) -> dict:
    return {
        "ok": True,
        "tool": name,
        "evidence_refs": evidence_refs or [],
        "data": data,
        "coverage": round(coverage, 3),
        "unavailable": unavailable or [],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def failure(name: str, error: str, message: str) -> dict:
    """A tool failure is data for the model to reason about, never an exception."""
    return {
        "ok": False, "tool": name, "error": error, "message": message,
        "evidence_refs": [], "data": None, "coverage": 0.0, "unavailable": [name],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def ref(kind: str, ident: Any, code: str | None = None) -> dict:
    return {"type": kind, "id": str(ident), "code": code}
