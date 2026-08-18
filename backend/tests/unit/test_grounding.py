"""The grounding guard. Its job is to reject plausible-sounding fabrication."""
import pytest

from app.agent import guard

SIGNAL_ID = "018f1111-2222-3333-4444-555555555555"

EVIDENCE = {
    "url_analyzer": {
        "data": {
            "risk": {"score": 78, "confidence": 0.82},
            "signals": [{
                "id": SIGNAL_ID, "code": "DOMAIN_AGE_UNDER_30D",
                "contribution": 18.0, "observed_value": "6",
            }],
        },
        "evidence_refs": [
            {"type": "security_signal", "id": SIGNAL_ID, "code": "DOMAIN_AGE_UNDER_30D"},
        ],
    }
}

GOOD = {
    "simple_explanation": "This link is possibly unsafe. The website was registered very "
                          "recently. We recommend going back.",
    "technical_details": f"Risk 78/100, confidence 0.82. DOMAIN_AGE_UNDER_30D fired: registered "
                         f"6 days ago, contribution 18.0 [security_signal:{SIGNAL_ID}]. "
                         f"Possible phishing.",
    "evidence_refs": [{"type": "security_signal", "id": SIGNAL_ID, "code": "DOMAIN_AGE_UNDER_30D"}],
}


def verify(output, coverage=0.9, anonymiser=False):
    return guard.verify(output, EVIDENCE, coverage=coverage, anonymiser=anonymiser)


def test_well_grounded_output_passes():
    result = verify(GOOD)
    assert result.passed, result.violations


class TestRejections:
    def test_fabricated_number(self):
        bad = {**GOOD, "technical_details": GOOD["technical_details"].replace("18.0", "41.7")}
        assert not verify(bad).passed

    def test_fabricated_evidence_id(self):
        bad = {**GOOD, "evidence_refs": [
            {"type": "security_signal", "id": "deadbeef-0000-0000-0000-000000000000"},
        ]}
        assert not verify(bad).passed

    def test_uncited_inline_citation(self):
        bad = {**GOOD, "technical_details":
               GOOD["technical_details"] + " See [anomaly:99999999-1111-1111-1111-111111111111]."}
        assert not verify(bad).passed

    @pytest.mark.parametrize("phrase", [
        "The scan was caused by the device compromise.",
        "The anomaly led to the incident.",
        "This happened because of the earlier scan.",
        "The spike occurred as a result of the phishing page.",
    ])
    def test_causal_language(self, phrase):
        bad = {**GOOD, "technical_details": GOOD["technical_details"] + " " + phrase}
        assert not verify(bad).passed, f"should reject: {phrase}"

    @pytest.mark.parametrize("phrase", [
        "This link is confirmed malicious.",
        "The attacker is operating from this host.",
        "We definitely identified the person behind it.",
    ])
    def test_overclaiming(self, phrase):
        assert not verify({**GOOD, "simple_explanation": phrase}).passed

    def test_unmasking_claim(self):
        bad = {**GOOD, "technical_details":
               GOOD["technical_details"] + " The real IP behind the VPN belongs to the operator."}
        assert not verify(bad, anonymiser=True).passed

    def test_empty_section(self):
        assert not verify({**GOOD, "simple_explanation": ""}).passed

    def test_confident_verdict_on_thin_evidence(self):
        thin = {
            "simple_explanation": "This is high risk.",
            "technical_details": "Risk 78/100.",
            "evidence_refs": [],
        }
        assert not verify(thin, coverage=0.2).passed


class TestHedging:
    def test_missing_hedge_warns_but_does_not_reject(self):
        blunt = {
            "simple_explanation": "The domain was registered 6 days ago.",
            "technical_details": f"DOMAIN_AGE_UNDER_30D observed 6 [security_signal:{SIGNAL_ID}].",
            "evidence_refs": GOOD["evidence_refs"],
        }
        result = verify(blunt)
        assert result.passed
        assert any("hedg" in w for w in result.warnings)


class TestEmptyEvidence:
    def test_no_evidence_means_no_valid_citation(self):
        output = {
            "simple_explanation": "Insufficient evidence to assess.",
            "technical_details": "No evidence records were retrievable.",
            "evidence_refs": [],
        }
        assert guard.verify(output, {}, coverage=0.0, anonymiser=False).passed

    def test_asserting_a_verdict_with_no_evidence_is_rejected(self):
        output = {
            "simple_explanation": "This device is compromised.",
            "technical_details": "The device sent 4120399100 bytes.",
            "evidence_refs": [],
        }
        assert not guard.verify(output, {}, coverage=0.0, anonymiser=False).passed


class TestTimestampHandling:
    """Regression: quoting a timestamp from the evidence must not read as fabrication.

    The evidence stores "2026-08-18T14:17:19"; the model naturally writes "at 14:17".
    The number scanner could see the "14" in the model's prose but not in the
    evidence (where it follows a "T"), so every quoted time was reported as an
    invented number and correct answers were pushed into the fallback path.
    """

    EVIDENCE = {
        "incident_db": {
            "ok": True,
            "data": {
                "incident": {"id": "018f0000-0000-0000-0000-000000000001",
                             "first_event_at": "2026-08-18T14:11:18+00:00"},
                "events": [
                    {"sequence_no": 1, "occurred_at": "2026-08-18T14:17:19+00:00",
                     "relation_score": 0.884},
                ],
            },
            "evidence_refs": [{"type": "incident",
                               "id": "018f0000-0000-0000-0000-000000000001"}],
        }
    }

    def _verify(self, technical):
        return guard.verify(
            {
                "simple_explanation": "Two events possibly relate; review them.",
                "technical_details": technical,
                "evidence_refs": [{"type": "incident",
                                   "id": "018f0000-0000-0000-0000-000000000001"}],
            },
            self.EVIDENCE, coverage=0.9, anonymiser=False,
        )

    def test_clock_time_from_evidence_is_accepted(self):
        result = self._verify(
            "The device was observed at 14:11 and the anomaly followed at 14:17 "
            "[incident:018f0000-0000-0000-0000-000000000001]."
        )
        assert result.passed, result.violations

    def test_full_iso_timestamp_from_evidence_is_accepted(self):
        result = self._verify(
            "First event 2026-08-18T14:11:18+00:00 "
            "[incident:018f0000-0000-0000-0000-000000000001]."
        )
        assert result.passed, result.violations

    def test_invented_timestamp_is_still_rejected(self):
        result = self._verify(
            "The device was observed at 2026-01-02T03:04:05+00:00 "
            "[incident:018f0000-0000-0000-0000-000000000001]."
        )
        assert not result.passed
        assert any("timestamp" in v for v in result.violations)

    def test_real_fabricated_quantity_is_still_rejected(self):
        result = self._verify(
            "At 14:17 the device sent 9999 packets "
            "[incident:018f0000-0000-0000-0000-000000000001]."
        )
        assert not result.passed
        assert any("9999" in v for v in result.violations)

    def test_each_fabricated_value_is_reported_once(self):
        result = self._verify(
            "Saw 4242 here, 4242 again and 4242 once more "
            "[incident:018f0000-0000-0000-0000-000000000001]."
        )
        assert len([v for v in result.violations if "4242" in v]) == 1


class TestCitationEnforcement:
    """Rule 2 is "cite everything". A citation style the checker cannot see is a
    check that silently does nothing — observed live, where a model wrote
    `[type:anomaly id:...]` and the whole inline-citation check became a no-op."""

    def test_alternate_citation_style_is_recognised(self):
        good = {
            **GOOD,
            "technical_details": (
                f"DOMAIN_AGE_UNDER_30D fired, observed 6 against threshold 30 "
                f"[type:security_signal id:{SIGNAL_ID}]. Possible phishing."
            ),
        }
        assert verify(good).passed

    def test_alternate_style_with_an_invented_id_is_still_rejected(self):
        bad = {
            **GOOD,
            "technical_details": (
                "Observed 6 days [type:anomaly id:99999999-1111-1111-1111-111111111111]."
            ),
        }
        assert not verify(bad).passed

    def test_prose_citing_nothing_at_all_is_rejected(self):
        uncited = {
            **GOOD,
            "technical_details": (
                "The domain was registered 6 days ago and the page requests credentials. "
                "This is consistent with possible phishing, and the operator should treat "
                "the destination with caution before entering anything at all."
            ),
        }
        result = verify(uncited)
        assert not result.passed
        assert any("no inline citation" in v for v in result.violations)

    def test_a_short_note_is_not_forced_to_cite(self):
        brief = {
            **GOOD,
            "simple_explanation": "Insufficient evidence to assess.",
            "technical_details": "No usable evidence records were retrievable.",
            "evidence_refs": [],
        }
        assert guard.verify(brief, {}, coverage=0.0, anonymiser=False).passed
