"""Correlation scoring. Temporal proximity alone must never link two events."""
import pytest

from app.services.correlation.rules import (
    AXIS_WEIGHTS, LINK_THRESHOLD, RULES, RULES_BY_ID, relation_score, temporal_score,
)


class TestTemporalDecay:
    def test_simultaneous_events_score_one(self):
        assert temporal_score(0) == 1.0

    def test_decay_is_monotonic(self):
        scores = [temporal_score(t) for t in (0, 60, 360, 900, 1800, 3600)]
        assert scores == sorted(scores, reverse=True)

    def test_six_minutes_is_about_two_thirds(self):
        assert temporal_score(360) == pytest.approx(0.67, abs=0.01)

    def test_thirty_minutes_is_weak(self):
        assert temporal_score(1800) < 0.15


class TestRelationScore:
    def test_temporal_alone_cannot_link(self):
        """The whole point: coincidence in time is not a relationship."""
        assert relation_score(1.0, "none", pattern_matched=False) < LINK_THRESHOLD

    def test_temporal_plus_pattern_without_entity_still_below_threshold(self):
        assert relation_score(1.0, "none", pattern_matched=True) < LINK_THRESHOLD

    def test_same_device_and_pattern_links(self):
        assert relation_score(0.67, "same_device", pattern_matched=True) >= LINK_THRESHOLD

    def test_same_subnet_needs_the_pattern_axis(self):
        with_pattern = relation_score(0.67, "same_subnet", pattern_matched=True)
        without = relation_score(0.67, "same_subnet", pattern_matched=False)
        assert with_pattern >= LINK_THRESHOLD
        assert without < LINK_THRESHOLD

    def test_axes_sum_to_one(self):
        assert sum(AXIS_WEIGHTS.values()) == pytest.approx(1.0)

    def test_score_is_bounded(self):
        assert 0.0 <= relation_score(1.0, "same_device", True) <= 1.0
        assert relation_score(0.0, "none", False) == 0.0


class TestRuleCatalogue:
    def test_every_rule_has_a_window_and_basis(self):
        for rule in RULES:
            assert rule.window_minutes > 0
            assert rule.entity_basis in {"same_device", "same_destination", "same_subnet", "same_user"}
            assert rule.rationale

    def test_rule_ids_are_unique(self):
        assert len(RULES_BY_ID) == len(RULES)

    def test_no_rule_relies_on_time_alone(self):
        for rule in RULES:
            assert rule.entity_basis != "none"
