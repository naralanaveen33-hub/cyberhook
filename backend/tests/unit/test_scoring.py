"""The scoring engine is the only thing allowed to produce a risk number.

These are golden-file style: a weight change that moves any of these must be a
conscious decision, not a side effect.
"""
import pytest

from app.db.enums import RiskBand
from app.services.scoring.catalog import URL_SIGNALS, graded, rising
from app.services.scoring.device_catalog import DEVICE_SIGNALS, DEVICE_THRESHOLDS, DeviceFacts
from app.services.scoring.engine import score
from app.services.url_scanner.extractors import Features


def benign() -> Features:
    return Features(
        url_length=23, host_length=11, entropy=2.9, registered_domain="example.com", tld="com",
        brand_similarity=0.3, domain_age_days=9000, whois_registrar="R", whois_privacy=False,
        dns_a_count=1, dns_mx_present=True, dns_ttl=3600, tls_valid=True, tls_self_signed=False,
        tls_age_days=100, asn_org="Cloud Inc", content_has_password_field=False,
        content_form_external_post=False,
        reputation={"consensus": {"verdict": "clean", "responding": 1, "agreeing": 0, "configured": 1}},
    )


def phishing() -> Features:
    return Features(
        url_length=61, host_length=30, subdomain_count=1, entropy=4.12,
        registered_domain="example-bank.tk", tld="tk", suspicious_tld=True,
        suspicious_tld_strength=0.9, suspicious_keywords=["login", "secure", "verify"],
        brand_similarity=0.91, brand_target="example-bank.com", domain_age_days=6,
        whois_privacy=True, whois_registrar="Privacy Co", dns_a_count=1, dns_mx_present=False,
        dns_ttl=300, tls_valid=False, tls_self_signed=False, asn_org="Bulletproof BV",
        content_has_password_field=True, content_form_external_post=True,
        reputation={"consensus": {"verdict": "suspicious", "responding": 1, "agreeing": 1,
                                  "configured": 1}},
    )


class TestBands:
    def test_benign_scores_low(self):
        r = score(benign())
        assert r.band is RiskBand.LOW
        assert r.score <= 20

    def test_phishing_scores_critical(self):
        r = score(phishing())
        assert r.band is RiskBand.CRITICAL
        assert r.score >= 76

    @pytest.mark.parametrize("value,band", [
        (0, RiskBand.LOW), (20, RiskBand.LOW), (21, RiskBand.MEDIUM), (50, RiskBand.MEDIUM),
        (51, RiskBand.HIGH), (75, RiskBand.HIGH), (76, RiskBand.CRITICAL), (100, RiskBand.CRITICAL),
    ])
    def test_band_boundaries(self, value, band):
        from app.db.enums import band_for_score
        assert band_for_score(value) is band


class TestDeterminism:
    def test_same_input_same_output(self):
        f = phishing()
        first, second = score(f), score(f)
        assert first.to_dict() == second.to_dict()
        assert [s.contribution for s in first.signals] == [s.contribution for s in second.signals]

    def test_ledger_sums_to_raw_score(self):
        r = score(phishing())
        total = sum(s.contribution for s in r.signals if s.data_available)
        assert abs(total - r.raw_score) < 0.001

    def test_score_is_capped_at_100(self):
        f = phishing()
        r = score(f, weights={s.code: 500.0 for s in URL_SIGNALS})
        assert r.score == 100
        assert r.raw_score > 100  # uncapped value is retained for tie-breaking


class TestMissingEvidence:
    def test_no_evidence_is_unknown_never_low(self):
        r = score(Features())
        assert r.band is RiskBand.UNKNOWN, "missing evidence must never read as safety"

    def test_missing_whois_does_not_imply_old_domain(self):
        f = benign()
        f.domain_age_days = None
        r = score(f)
        age = next(s for s in r.signals if s.code == "DOMAIN_AGE_UNDER_30D")
        assert age.data_available is False
        assert age.contribution == 0.0

    def test_unavailable_signals_lower_coverage(self):
        full = score(benign())
        partial_features = benign()
        partial_features.tls_valid = None
        partial_features.tls_self_signed = None
        partial = score(partial_features)
        assert partial.evidence_coverage < full.evidence_coverage


class TestConfidence:
    def test_confidence_is_separate_from_score(self):
        f = phishing()
        high_cov = score(f)
        f.reputation = {}
        f.domain_age_days = None
        f.tls_valid = None
        low_cov = score(f)
        assert low_cov.confidence < high_cov.confidence

    def test_confidence_within_bounds(self):
        for features in (benign(), phishing(), Features()):
            r = score(features)
            assert 0.0 <= r.confidence <= 1.0


class TestRamps:
    def test_graded_ramp(self):
        assert graded(0, 0, 30) == 1.0
        assert graded(30, 0, 30) == 0.0
        assert graded(6, 0, 30) == pytest.approx(0.8)
        assert graded(None, 0, 30) == 0.0

    def test_rising_ramp(self):
        assert rising(0.85, 0.85, 1.0) == 0.0
        assert rising(1.0, 0.85, 1.0) == 1.0
        assert rising(2.0, 0.85, 1.0) == 1.0  # clamped


class TestDeviceScoring:
    def _score(self, facts):
        return score(facts, signals=DEVICE_SIGNALS, thresholds=DEVICE_THRESHOLDS)

    def test_insufficient_baseline_is_unknown(self):
        r = self._score(DeviceFacts(is_authorized=False, first_seen_hours=1.0, baseline_samples=3))
        assert r.band is RiskBand.UNKNOWN

    def test_known_quiet_device_is_low(self):
        r = self._score(DeviceFacts(is_authorized=True, first_seen_hours=900.0,
                                    baseline_samples=200, rare_destination_ratio=0.0,
                                    off_hours_ratio=0.0))
        assert r.band is RiskBand.LOW

    def test_unknown_device_with_anomalies_is_elevated(self):
        r = self._score(DeviceFacts(is_authorized=False, first_seen_hours=2.0,
                                    hostname_known=False, baseline_samples=41,
                                    high_anomalies_24h=1, rare_destination_ratio=0.5,
                                    off_hours_ratio=0.05, open_incidents=1))
        assert r.band in (RiskBand.MEDIUM, RiskBand.HIGH)
        assert r.score >= 40


class TestObservationGate:
    """A scan that observed nothing about the destination must not assert a band.

    This gate exists because the lexical and redirect families alone carry enough
    weight (131 of 260 points) to clear the coverage floor, so a scan whose fetch,
    DNS, TLS, WHOIS and reputation lookups all failed would otherwise be reported
    LOW purely on URL-string heuristics.
    """

    def _url_string_only(self) -> Features:
        from app.services.url_scanner.extractors import (
            extract_content, extract_lexical, extract_redirects,
        )
        from app.services.url_scanner.fetcher import FetchResult
        from app.services.url_scanner.validator import normalise

        f = Features()
        parsed = normalise("http://example.com/x")
        fetch = FetchResult(final_url=parsed.normalised, status=None, error="timeout")
        extract_lexical(parsed, f)
        extract_redirects(fetch, f)
        extract_content(fetch, parsed.host, f)
        return f

    def test_url_string_evidence_alone_is_unknown(self):
        r = score(self._url_string_only())
        assert r.band is RiskBand.UNKNOWN
        assert r.evidence_coverage > 0.45, "the coverage floor alone would have passed this"

    def test_one_observational_family_is_enough_to_assert(self):
        f = self._url_string_only()
        f.dns_a_count = 1
        f.dns_mx_present = True
        f.dns_ttl = 3600
        assert score(f).band is not RiskBand.UNKNOWN

    def test_no_signal_claims_observation_it_did_not_make(self):
        from app.services.scoring.catalog import OBSERVATIONAL_KINDS

        mislabelled = [
            s.code for s in URL_SIGNALS
            if s.kind.value in OBSERVATIONAL_KINDS and s.source == "lexical"
        ]
        assert not mislabelled, f"lexical signals filed under an observational kind: {mislabelled}"

    def test_download_signal_requires_an_actual_response(self):
        f = self._url_string_only()
        r = score(f)
        download = next(s for s in r.signals if s.code == "DOWNLOAD_OFFERED")
        assert download.data_available is False
