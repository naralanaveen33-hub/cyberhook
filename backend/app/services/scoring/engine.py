"""The deterministic scoring engine.

Pure functions over extracted facts. Same input, same output, always. No model,
no randomness, no network call. This is the only thing in CyberSentinel allowed
to produce a risk number.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.db.enums import RiskBand, band_for_score
from app.services.scoring.catalog import (
    DEFAULT_THRESHOLDS, SCORING_VERSION, SOURCE_RELIABILITY, Signal, URL_SIGNALS,
)


@dataclass(slots=True)
class SignalResult:
    code: str
    kind: str
    label: str
    triggered: bool
    strength: float
    observed_value: str | None
    threshold_value: str | None
    weight: float
    contribution: float
    data_available: bool
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code, "kind": self.kind, "label": self.label,
            "triggered": self.triggered, "strength": round(self.strength, 4),
            "observed_value": self.observed_value, "threshold_value": self.threshold_value,
            "weight": self.weight, "contribution": round(self.contribution, 3),
            "data_available": self.data_available, "source": self.source,
        }


@dataclass(slots=True)
class ScoreResult:
    score: int
    raw_score: float
    band: RiskBand
    confidence: float
    evidence_coverage: float
    scoring_version: str
    signals: list[SignalResult] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)

    @property
    def triggered(self) -> list[SignalResult]:
        return sorted(
            (s for s in self.signals if s.triggered),
            key=lambda s: s.contribution,
            reverse=True,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score if self.band is not RiskBand.UNKNOWN else None,
            "raw_score": round(self.raw_score, 3),
            "band": self.band.value,
            "confidence": self.confidence,
            "evidence_coverage": self.evidence_coverage,
            "scoring_version": self.scoring_version,
        }


def score(
    features: Any,
    *,
    signals: tuple[Signal, ...] = URL_SIGNALS,
    weights: dict[str, float] | None = None,
    thresholds: dict[str, Any] | None = None,
    version: str = SCORING_VERSION,
) -> ScoreResult:
    thresholds = thresholds or DEFAULT_THRESHOLDS
    weights = weights or {}
    results: list[SignalResult] = []
    raw = 0.0
    available_weight = 0.0
    total_weight = 0.0

    for signal in signals:
        weight = float(weights.get(signal.code, signal.weight))
        total_weight += weight
        ev = signal.evaluate(features)
        contribution = weight * ev.strength if ev.available else 0.0
        if ev.available:
            available_weight += weight
            raw += contribution
        results.append(
            SignalResult(
                code=signal.code,
                kind=signal.kind.value,
                label=signal.render_label(ev),
                triggered=bool(ev.available and ev.strength > 0),
                strength=ev.strength,
                observed_value=ev.observed,
                threshold_value=ev.threshold,
                weight=weight,
                contribution=contribution,
                data_available=ev.available,
                source=signal.source,
            )
        )

    coverage = round(available_weight / total_weight, 3) if total_weight else 0.0
    capped = min(100, int(round(raw)))
    band = band_for_score(capped)

    # Missing evidence must never read as safety. Two independent gates:
    #   1. not enough total weight was evaluable, or
    #   2. nothing was actually observed about the destination — only its URL string.
    min_coverage = float(thresholds.get("min_coverage", 0.45))
    required_kinds = set(thresholds.get("require_observation") or [])
    observed_kinds = {r.kind for r in results if r.data_available} & required_kinds
    if coverage < min_coverage or (required_kinds and not observed_kinds):
        band = RiskBand.UNKNOWN

    confidence = _confidence(results, coverage, thresholds)
    unavailable = sorted({r.source for r in results if not r.data_available})

    return ScoreResult(
        score=capped,
        raw_score=raw,
        band=band,
        confidence=confidence,
        evidence_coverage=coverage,
        scoring_version=version,
        signals=results,
        unavailable=unavailable,
    )


def _confidence(results: list[SignalResult], coverage: float, thresholds: dict) -> float:
    cw = thresholds.get("confidence_weights", DEFAULT_THRESHOLDS["confidence_weights"])
    available = [r for r in results if r.data_available]
    if not available:
        return 0.0

    total_w = sum(r.weight for r in available) or 1.0
    reliability = sum(SOURCE_RELIABILITY.get(r.source, 0.5) * r.weight for r in available) / total_w

    # Agreement counts distinct signal *kinds*, not raw signal count: four lexical
    # signals firing is one family agreeing, not four independent confirmations.
    kinds_available = {r.kind for r in available}
    kinds_triggered = {r.kind for r in available if r.triggered}
    agreement = len(kinds_triggered) / len(kinds_available) if kinds_available else 0.0
    if not kinds_triggered:
        agreement = 1.0  # unanimous "nothing fired" is itself a consistent picture

    value = (
        cw["coverage"] * coverage
        + cw["source_reliability"] * reliability
        + cw["agreement"] * agreement
    )
    return round(max(0.0, min(1.0, value)), 3)
