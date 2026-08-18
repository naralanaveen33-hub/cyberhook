"""Structured tool registry.

Every tool is read-only, JSON-schema described, and returns the same envelope.
`report_generator` is the single exception that writes, and it can only write
rows built from evidence the agent already cited.
"""
from __future__ import annotations

from app.agent.tools.base import TOOL_REGISTRY, ToolSpec, envelope, failure
from app.agent.tools import incident_tools, network_tools, url_tools  # noqa: F401  (registers)

__all__ = ["TOOL_REGISTRY", "ToolSpec", "envelope", "failure"]
