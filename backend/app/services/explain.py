"""Dataset-backed explanation. No model, no network call, no inference.

The scoring engine decides *what* fired and how much it counted; this layer only
looks up static editorial text for those facts. Every indicator shown is keyed to
a signal that actually triggered on this scan, so an explanation can never cite
evidence the scan did not produce.

This is the entire explanation path for the checkpoint — there is no LLM in it.
The deterministic engine remains the sole source of the risk score; nothing here
creates, adjusts, or overrides it.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from app.db.enums import RiskBand

_DATA = Path(__file__).resolve().parent.parent / "data" / "security_knowledge.json"

#: How many indicators to show. The checkpoint is meant to be readable at a
#: glance; the full ledger stays on the scan detail page.
MAX_INDICATORS = 4

#: A named threat needs corroboration. One line is a hint, not a case — and the
#: honest response to thin evidence is to say the analysis is partial, never to
#: pad the list with signals the scan did not produce.
MIN_INDICATORS = 2

#: Coverage below which a completed scan is described as partial rather than full.
PARTIAL_COVERAGE = 0.8


@lru_cache(maxsize=1)
def knowledge() -> dict[str, Any]:
    with _DATA.open(encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def _by_id() -> dict[str, dict]:
    return {c["id"]: c for c in knowledge()["categories"]}


@lru_cache(maxsize=1)
def _by_classifier() -> dict[str, dict]:
    """Reverse index from the scanner's ThreatCategory values to dataset records."""
    out: dict[str, dict] = {}
    for cat in knowledge()["categories"]:
        for name in cat.get("classifier_categories", []):
            out[name] = cat
    return out


def category(category_id: str) -> dict | None:
    return _by_id().get(category_id)


def indicator_text(code: str) -> str | None:
    return knowledge()["indicators"].get(code)


def choose_category(
    detection_categories: Iterable[str],
    fired_codes: Iterable[str],
    domain: str = "url",
) -> dict | None:
    """Select the single threat to lead with, deterministically.

    Classifier detections are considered first — those rules encode real
    precedence and are backed by the scoring ledger. Failing that, categories are
    matched by how many of their indicators actually fired. Ties break on the
    dataset's fixed `priority`, so identical evidence always yields the same
    answer; nothing here is arbitrary or order-of-iteration dependent.
    """
    fired = set(fired_codes)

    def in_scope(cat: dict) -> bool:
        # A network-only pattern must never be presented as a verdict on a URL,
        # and vice versa: the two share signal vocabulary but not meaning.
        return cat.get("domain", "url") == domain

    matched = [
        _by_classifier()[c] for c in detection_categories
        if c in _by_classifier() and in_scope(_by_classifier()[c])
    ]
    if matched:
        return min(matched, key=lambda c: c["priority"])

    if not fired:
        return None

    candidates = []
    for cat in knowledge()["categories"]:
        if cat["id"] == "unknown" or not in_scope(cat):
            continue
        overlap = len(fired & set(cat.get("indicators", [])))
        if overlap:
            candidates.append((overlap, cat))
    if not candidates:
        return None

    best_overlap = max(n for n, _ in candidates)
    strongest = [c for n, c in candidates if n == best_overlap]
    return min(strongest, key=lambda c: c["priority"])


def build_indicators(fired_codes: list[str], preferred: list[str] | None = None) -> list[str]:
    """Plain-language lines for signals that actually fired.

    `preferred` (the chosen category's indicator list) floats the ones that
    explain *this* threat to the top. Signals with no dataset entry are dropped
    rather than rendered as a raw code, and nothing is added that did not fire.
    """
    order = {code: i for i, code in enumerate(preferred or [])}
    ranked = sorted(fired_codes, key=lambda c: order.get(c, len(order)))
    out: list[str] = []
    for code in ranked:
        text = indicator_text(code)
        if text and text not in out:
            out.append(text)
        if len(out) >= MAX_INDICATORS:
            break
    return out


def analysis_state(band: RiskBand, coverage: float, unavailable: list[str] | None) -> str:
    """FULL, PARTIAL or INSUFFICIENT — describing how complete the scan was.

    Distinct from the risk band: a scan can be complete and low risk, or partial
    yet still produce a usable score from what was analysable.
    """
    if band is RiskBand.UNKNOWN:
        return "INSUFFICIENT"
    if unavailable or coverage < PARTIAL_COVERAGE:
        return "PARTIAL"
    return "FULL"


def explain_scan(
    *,
    band: RiskBand,
    fired_codes: list[str],
    detection_categories: list[str],
    coverage: float = 1.0,
    unavailable: list[str] | None = None,
) -> dict[str, Any]:
    """The checkpoint payload: one threat, a few real indicators, and what to do.

    Never invents a threat: a low-risk or unclassifiable scan reports no threat
    type rather than reaching for the nearest label.
    """
    data = knowledge()
    state = analysis_state(band, coverage, unavailable)
    base = {
        "analysis": state,
        "analysis_note": data["analysis_notes"][state],
        "source": "dataset",
        "dataset_version": data["version"],
    }

    if band is RiskBand.UNKNOWN:
        unknown = category("unknown")
        return {
            **base,
            "threat_type": None,
            "display_name": None,
            "summary": data["bands"]["UNKNOWN"],
            "matched_indicators": build_indicators(fired_codes),
            "recommendations": unknown["recommendations"],
        }

    if band is RiskBand.LOW:
        # A low score is not a threat classification. Say what was found and stop.
        return {
            **base,
            "threat_type": None,
            "display_name": None,
            "summary": data["low_risk"]["summary"],
            "matched_indicators": build_indicators(fired_codes),
            "recommendations": [data["low_risk"]["recommendation"]],
        }

    record = choose_category(detection_categories, fired_codes)
    if record is None:
        return {
            **base,
            "threat_type": None,
            "display_name": None,
            "summary": data["bands"].get(band.value, ""),
            "matched_indicators": build_indicators(fired_codes),
            "recommendations": category("unknown")["recommendations"],
        }

    indicators = build_indicators(fired_codes, record.get("indicators"))
    if state == "FULL" and len(indicators) < MIN_INDICATORS:
        state = "PARTIAL"
        base = {**base, "analysis": state, "analysis_note": data["analysis_notes"][state]}

    return {
        **base,
        "threat_type": record["id"],
        "display_name": record["name"],
        "summary": record["description"],
        "matched_indicators": indicators,
        "recommendations": record["recommendations"],
    }
