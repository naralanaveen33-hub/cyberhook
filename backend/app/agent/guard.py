"""Grounding guard: deterministic post-checks on the model's output.

No second LLM pass. Every check either resolves against stored evidence or fails.
A response that fails is not shown as an AI assessment.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

CAUSAL_PATTERNS = re.compile(
    r"\b(caused by|led to|because of|as a result of|resulted in|which caused|due to the attack)\b",
    re.I,
)
HEDGE_TERMS = re.compile(
    r"\b(possible|possibly|suspected|potentially|consistent with|appears|may|might|likely|indicates)\b",
    re.I,
)
OVERCLAIM = re.compile(
    r"\b(definitely|certainly|confirmed malicious|proven|without doubt|we traced (them|him|her)|"
    r"the attacker is|identified the (person|individual|user behind))\b",
    re.I,
)
UNMASK = re.compile(
    r"\b(real ip|original ip is|actual ip|behind the vpn is|unmask|deanonymi[sz]|true identity)\b",
    re.I,
)
#: The prompt asks for [type:id]. Models also emit [type:<kind> id:<uuid>], so both
#: are recognised — a citation style the checker cannot see is a check that silently
#: does nothing, which is worse than a strict one that fails loudly.
CITATION = re.compile(
    r"\[([a-z_]+):\s*([0-9a-fA-F-]{8,36}|[A-Z_]+)\]"
    r"|\[type:\s*([a-z_]+)\s+id:\s*([0-9a-fA-F-]{8,36})\]"
)
NUMBER = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w%])")

#: ISO datetimes and clock times. These need their own handling: the evidence
#: stores "2026-08-18T14:17:19", where the NUMBER pattern cannot see the "14"
#: (it is preceded by a word character), while the model writes "at 14:17",
#: where it can. That asymmetry made every quoted timestamp look like a
#: fabricated number and pushed correct answers into the fallback path.
TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|(?<![\d:])\d{1,2}:\d{2}(?::\d{2})?(?![\d:])"
)

#: Numbers that are structural rather than factual claims about the evidence.
_ALWAYS_OK = {"0", "1", "2", "3", "4", "5", "100", "24", "10", "7", "30", "60"}


@dataclass(slots=True)
class GuardResult:
    passed: bool
    violations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def notes(self) -> str:
        parts = [f"VIOLATION: {v}" for v in self.violations]
        parts += [f"warning: {w}" for w in self.warnings]
        return "; ".join(parts)


def _collect_numbers(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        for v in obj.values():
            _collect_numbers(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _collect_numbers(v, out)
    elif isinstance(obj, bool):
        return
    elif isinstance(obj, (int, float)):
        out.add(str(obj))
        out.add(str(int(obj)) if float(obj).is_integer() else str(obj))
        out.add(f"{float(obj):.1f}".rstrip("0").rstrip("."))
        out.add(f"{float(obj):.2f}".rstrip("0").rstrip("."))
    elif isinstance(obj, str):
        for m in NUMBER.finditer(obj):
            out.add(m.group())
        # Digit runs inside timestamps, so a time the model quotes back is known.
        for stamp in TIMESTAMP.findall(obj):
            out.update(re.findall(r"\d+", stamp))


def _collect_ids(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("id", "scan_id", "device_id", "incident_id", "source_id", "analysis_id") and isinstance(v, str):
                out.add(v.lower())
            _collect_ids(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _collect_ids(v, out)


def verify(output: dict, evidence: dict, *, coverage: float, anonymiser: bool) -> GuardResult:
    result = GuardResult(passed=True)
    simple = output.get("simple_explanation") or ""
    technical = output.get("technical_details") or ""
    refs = output.get("evidence_refs") or []
    text = f"{simple}\n{technical}"

    if not simple.strip() or not technical.strip():
        result.violations.append("empty explanation section")

    valid_ids: set[str] = set()
    _collect_ids(evidence, valid_ids)
    valid_codes = {str(c).upper() for c in _codes(evidence)}

    # 1. every declared ref must exist in the evidence
    for r in refs:
        rid = str(r.get("id", "")).lower()
        if rid and rid not in valid_ids:
            result.violations.append(f"evidence_ref id not present in evidence: {r.get('id')}")

    # 2. every inline citation must be declared
    declared = {str(r.get("id", "")).lower() for r in refs} | {
        str(r.get("code", "")).upper() for r in refs if r.get("code")
    }
    citations = [
        (kind or alt_kind, ident or alt_ident)
        for kind, ident, alt_kind, alt_ident in CITATION.findall(technical)
    ]
    for kind, ident in citations:
        token = ident.lower() if "-" in ident else ident.upper()
        known = token in declared or token in valid_ids or token in valid_codes
        if not known:
            result.violations.append(f"citation [{kind}:{ident}] is not backed by evidence")

    # Rule 2 is "cite everything". Enforce the floor: prose that cites nothing at
    # all cannot be checked against anything, so it is not an acceptable answer.
    if refs and not citations and len(technical.split()) > 25:
        result.violations.append(
            "technical details contain no inline citation of the form [type:id]"
        )

    # 3. numbers must come from the evidence
    evidence_numbers: set[str] = set()
    _collect_numbers(evidence, evidence_numbers)
    evidence_blob = json.dumps(evidence, default=str)

    # Timestamps are verified as timestamps, then masked out so their components
    # are not re-checked as bare quantities.
    masked = technical
    for stamp in dict.fromkeys(TIMESTAMP.findall(technical)):
        if stamp not in evidence_blob and not _time_in(stamp, evidence_blob):
            result.violations.append(f"timestamp {stamp} does not appear in the evidence")
        masked = masked.replace(stamp, " ")

    seen_numbers: set[str] = set()
    for m in NUMBER.finditer(masked):
        token = m.group()
        if token in _ALWAYS_OK or token in evidence_numbers or token in seen_numbers:
            continue
        stripped = token.rstrip("0").rstrip(".") if "." in token else token
        if stripped in evidence_numbers:
            continue
        seen_numbers.add(token)  # report each fabricated value once, not per mention
        result.violations.append(f"number {token} does not appear in the evidence")

    # 4/5/6. language rules
    if CAUSAL_PATTERNS.search(text):
        result.violations.append("causal language used between correlated events")
    if OVERCLAIM.search(text):
        result.violations.append("overclaiming language (certainty or attribution)")
    if UNMASK.search(text) or (anonymiser and re.search(r"\boriginal ip\b(?!\s*:\s*not observable)", text, re.I)):
        result.violations.append("claim about unmasking or original IP behind anonymising infrastructure")

    # 7. coverage floor
    if coverage < 0.4 and not re.search(r"insufficient|could not|unavailable|not verified|unknown", text, re.I):
        result.violations.append("asserts a verdict despite evidence coverage below 0.40")

    if not HEDGE_TERMS.search(text):
        result.warnings.append("no hedging language found; classifications should be hedged")

    result.passed = not result.violations
    return result


def _time_in(stamp: str, blob: str) -> bool:
    """A bare clock time counts as present if some evidence timestamp carries it."""
    if "-" in stamp:  # a full date: substring match above is the only test
        return False
    parts = stamp.split(":")
    if len(parts) < 2:
        return False
    hh, mm = parts[0].zfill(2), parts[1]
    return f"T{hh}:{mm}" in blob or f" {hh}:{mm}" in blob


def _codes(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        if isinstance(obj.get("code"), str):
            found.append(obj["code"])
        for v in obj.values():
            found += _codes(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            found += _codes(v)
    return found
