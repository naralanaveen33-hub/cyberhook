"""The local security-knowledge engine.

Everything here runs with no API key, no network, and no model — that is the
point of the layer. Signal sets below are DEMO TEST fixtures: hand-built
combinations of real scanner signal codes, never real malicious URLs.
"""
from __future__ import annotations

import json

import pytest

from app.db.enums import RiskBand
from app.services.explain import (
    MAX_INDICATORS, analysis_state, build_indicators, category, choose_category,
    explain_scan, indicator_text, knowledge,
)

# --- DEMO TEST fixtures -------------------------------------------------------
# Signal combinations only. No real phishing or credential-harvesting sites.
TEST_PHISHING = ["CREDENTIAL_FORM_UNTRUSTED", "BRAND_SIMILARITY_HIGH", "TLS_ABSENT"]
TEST_CREDENTIAL_THEFT = ["CREDENTIAL_FORM_UNTRUSTED", "EXTERNAL_FORM_POST"]
TEST_TYPOSQUATTING = ["BRAND_SIMILARITY_HIGH", "EXCESSIVE_SUBDOMAINS"]
TEST_HOMOGRAPH = ["HOMOGRAPH_SUSPECTED", "AT_SYMBOL_IN_URL"]
TEST_OBFUSCATED_URL = ["URL_EXCESSIVE_LENGTH", "HIGH_ENTROPY_HOST", "EXCESSIVE_SUBDOMAINS"]
TEST_SUSPICIOUS_REDIRECT = ["EXCESSIVE_REDIRECTS", "CROSS_DOMAIN_REDIRECT", "SHORTENER_INVOLVED"]
TEST_MALWARE = ["REPUTATION_MALICIOUS", "SUSPICIOUS_TLD"]
TEST_MALICIOUS_DOWNLOAD = ["DOWNLOAD_OFFERED", "DOMAIN_AGE_UNDER_30D"]
TEST_SUSPICIOUS_DOMAIN = ["DOMAIN_AGE_UNDER_30D", "WHOIS_PRIVACY", "LOW_TTL"]
TEST_SUSPICIOUS_IP = ["IP_LITERAL_HOST"]
TEST_LOW_RISK = ["LOW_TTL"]


class TestDataset:
    def test_is_versioned_and_complete(self):
        data = knowledge()
        assert data["version"] == "1.0"
        assert data["categories"] and data["indicators"] and data["bands"]

    def test_covers_every_required_category(self):
        ids = {c["id"] for c in knowledge()["categories"]}
        required = {
            "phishing", "credential_theft", "typosquatting", "homograph_attack",
            "suspicious_domain", "url_obfuscation", "suspicious_redirect",
            "malware_distribution", "malicious_download", "scam",
            "command_and_control", "data_exfiltration", "suspicious_ip",
            "suspicious_port", "unknown",
        }
        assert required <= ids, f"missing: {required - ids}"

    def test_every_cited_indicator_has_plain_language_text(self):
        known = knowledge()["indicators"]
        for cat in knowledge()["categories"]:
            for code in cat.get("indicators", []):
                assert code in known, f"{cat['id']} cites unknown indicator {code}"

    def test_every_category_has_advice_and_a_priority(self):
        for cat in knowledge()["categories"]:
            assert cat["recommendations"], f"{cat['id']} has no advice"
            assert isinstance(cat["priority"], int)

    def test_priorities_are_ordered_as_specified(self):
        p = {c["id"]: c["priority"] for c in knowledge()["categories"]}
        assert p["phishing"] <= p["malware_distribution"] < p["homograph_attack"]
        assert p["homograph_attack"] < p["typosquatting"] < p["suspicious_redirect"]
        assert p["suspicious_redirect"] < p["url_obfuscation"] < p["suspicious_domain"]
        assert p["suspicious_domain"] < p["unknown"]

    def test_makes_no_absolute_or_statistical_claims(self):
        blob = json.dumps(knowledge()).lower()
        for phrase in ["definitely malicious", "is malicious", "confirmed attack",
                       "we have proven", "guaranteed", "% of attacks", "stole"]:
            assert phrase not in blob, f"dataset contains an unsupportable claim: {phrase!r}"

    def test_every_classifier_category_maps_somewhere(self):
        """A threat the scanner can emit must have somewhere to land."""
        from app.db.enums import ThreatCategory

        mapped = {n for c in knowledge()["categories"]
                  for n in c.get("classifier_categories", [])}
        emitted = {
            ThreatCategory.PHISHING.value, ThreatCategory.MALWARE_DISTRIBUTION.value,
            ThreatCategory.TYPOSQUAT.value, ThreatCategory.NEWLY_REGISTERED.value,
            ThreatCategory.SUSPICIOUS_REDIRECT.value, ThreatCategory.ANONYMISED_INFRA.value,
            ThreatCategory.UNCLASSIFIED.value,
        }
        assert emitted <= mapped, f"unmapped: {emitted - mapped}"


class TestPrimaryThreatSelection:
    def test_1_phishing_match(self):
        assert choose_category(["PHISHING"], TEST_PHISHING)["id"] == "phishing"

    def test_2_credential_theft_match(self):
        assert choose_category(["CREDENTIAL_HARVEST"], TEST_CREDENTIAL_THEFT)["id"] == "credential_theft"

    def test_3_typosquatting_match(self):
        assert choose_category(["TYPOSQUAT"], TEST_TYPOSQUATTING)["id"] == "typosquatting"

    def test_4_homograph_match(self):
        assert choose_category([], TEST_HOMOGRAPH)["id"] == "homograph_attack"

    def test_5_suspicious_redirect_match(self):
        assert choose_category([], TEST_SUSPICIOUS_REDIRECT)["id"] == "suspicious_redirect"

    def test_6_url_obfuscation_match(self):
        assert choose_category([], TEST_OBFUSCATED_URL)["id"] == "url_obfuscation"

    def test_7_malware_distribution_match(self):
        assert choose_category(["MALWARE_DISTRIBUTION"], TEST_MALWARE)["id"] == "malware_distribution"

    def test_8_suspicious_domain_match(self):
        assert choose_category([], TEST_SUSPICIOUS_DOMAIN)["id"] == "suspicious_domain"

    def test_malicious_download_match(self):
        assert choose_category([], TEST_MALICIOUS_DOWNLOAD)["id"] == "malicious_download"

    def test_suspicious_ip_match(self):
        assert choose_category([], TEST_SUSPICIOUS_IP)["id"] == "suspicious_ip"

    def test_9_multiple_matches_pick_the_highest_priority(self):
        """Phishing outranks typosquatting on the same evidence."""
        both = TEST_PHISHING + TEST_TYPOSQUATTING
        assert choose_category(["PHISHING", "TYPOSQUAT"], both)["id"] == "phishing"

    def test_10_no_match(self):
        assert choose_category([], []) is None

    def test_selection_is_deterministic(self):
        both = TEST_PHISHING + TEST_TYPOSQUATTING
        first = choose_category(["TYPOSQUAT", "PHISHING"], both)["id"]
        for _ in range(20):
            assert choose_category(["PHISHING", "TYPOSQUAT"], both)["id"] == first

    def test_never_labels_a_url_scan_with_a_network_only_category(self):
        chosen = choose_category([], ["VOLUME_SPIKE", "RARE_DESTINATION"])
        assert chosen is None or chosen.get("domain") != "network" or chosen["id"] != "data_exfiltration"


class TestIndicators:
    def test_only_reports_signals_that_actually_fired(self):
        assert build_indicators(["TLS_ABSENT"]) == [indicator_text("TLS_ABSENT")]

    def test_unknown_codes_are_dropped_never_invented(self):
        assert build_indicators(["NOT_A_REAL_SIGNAL"]) == []

    def test_is_capped_so_the_checkpoint_stays_readable(self):
        assert len(build_indicators(list(knowledge()["indicators"]))) <= MAX_INDICATORS

    def test_threat_specific_indicators_come_first(self):
        fired = ["LOW_TTL", "CREDENTIAL_FORM_UNTRUSTED"]
        preferred = category("phishing")["indicators"]
        assert build_indicators(fired, preferred)[0] == indicator_text("CREDENTIAL_FORM_UNTRUSTED")


class TestAnalysisState:
    def test_11_partial_scan_is_reported_as_partial_not_as_failure(self):
        state = analysis_state(RiskBand.MEDIUM, 0.6, ["tls.issuer"])
        assert state == "PARTIAL"
        out = explain_scan(band=RiskBand.MEDIUM, fired_codes=TEST_SUSPICIOUS_DOMAIN,
                           detection_categories=[], coverage=0.6, unavailable=["tls.issuer"])
        assert out["analysis"] == "PARTIAL"
        assert "could be safely analysed" in out["analysis_note"]

    def test_full_when_everything_completed(self):
        assert analysis_state(RiskBand.LOW, 1.0, []) == "FULL"

    def test_12_unknown_band_is_insufficient(self):
        assert analysis_state(RiskBand.UNKNOWN, 0.9, []) == "INSUFFICIENT"


class TestExplainScan:
    def test_phishing_end_to_end(self):
        out = explain_scan(band=RiskBand.HIGH, fired_codes=TEST_PHISHING,
                           detection_categories=["PHISHING"])
        assert out["threat_type"] == "phishing"
        assert out["display_name"] == "Phishing"
        assert out["matched_indicators"] and out["recommendations"]
        assert any("password" in r.lower() for r in out["recommendations"])

    def test_low_risk_names_no_threat(self):
        out = explain_scan(band=RiskBand.LOW, fired_codes=TEST_LOW_RISK, detection_categories=[])
        assert out["threat_type"] is None
        assert out["display_name"] is None
        assert "No significant suspicious indicators" in out["summary"]
        assert "normal browsing precautions" in out["recommendations"][0]

    def test_unknown_band_reports_insufficient_evidence(self):
        out = explain_scan(band=RiskBand.UNKNOWN, fired_codes=[], detection_categories=[])
        assert out["threat_type"] is None
        assert out["analysis"] == "INSUFFICIENT"
        assert "not the same as it being safe" in out["summary"]

    def test_unknown_band_is_never_upgraded_by_a_detection(self):
        out = explain_scan(band=RiskBand.UNKNOWN, fired_codes=TEST_PHISHING,
                           detection_categories=["PHISHING"])
        assert out["threat_type"] is None

    def test_a_named_threat_on_one_signal_is_only_a_partial_analysis(self):
        """One line is a hint, not a case — and padding it would be inventing evidence."""
        out = explain_scan(band=RiskBand.HIGH, fired_codes=["TLS_ABSENT"],
                           detection_categories=["PHISHING"])
        assert out["threat_type"] == "phishing"
        assert len(out["matched_indicators"]) == 1
        assert out["analysis"] == "PARTIAL"

    def test_a_corroborated_threat_shows_two_to_four_reasons(self):
        out = explain_scan(band=RiskBand.CRITICAL, fired_codes=TEST_PHISHING,
                           detection_categories=["PHISHING"])
        assert 2 <= len(out["matched_indicators"]) <= 4
        assert out["analysis"] == "FULL"

    def test_indicators_never_exceed_what_fired(self):
        out = explain_scan(band=RiskBand.HIGH, fired_codes=["TLS_ABSENT"],
                           detection_categories=["PHISHING"])
        assert out["matched_indicators"] == [indicator_text("TLS_ABSENT")]

    @pytest.mark.parametrize("band", list(RiskBand))
    def test_always_returns_a_renderable_payload(self, band):
        out = explain_scan(band=band, fired_codes=[], detection_categories=[])
        for key in ("threat_type", "display_name", "summary", "matched_indicators",
                    "recommendations", "analysis", "source", "dataset_version"):
            assert key in out
        assert isinstance(out["matched_indicators"], list)
        assert out["recommendations"]

    def test_payload_leaks_no_internal_identifiers(self):
        """The UI must never surface raw signal codes or database ids."""
        out = explain_scan(band=RiskBand.HIGH, fired_codes=TEST_PHISHING,
                           detection_categories=["PHISHING"])
        rendered = " ".join(out["matched_indicators"] + out["recommendations"] + [out["summary"]])
        for code in TEST_PHISHING:
            assert code not in rendered

    def test_the_dataset_never_supplies_a_score(self):
        out = explain_scan(band=RiskBand.CRITICAL, fired_codes=TEST_MALWARE,
                           detection_categories=["MALWARE_DISTRIBUTION"])
        assert "score" not in out and "risk_score" not in out


class TestNoModelRequired:
    def test_explanation_path_imports_no_model_client(self):
        """Checked against real imports, not prose — the module may *discuss* the LLM."""
        import ast

        import app.services.explain as mod

        tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        joined = " ".join(imported).lower()
        for banned in ["anthropic", "openai", "httpx", "requests", "agent", "socket", "urllib"]:
            assert banned not in joined, f"explanation path imports {banned}: {imported}"

    def test_works_offline_with_no_api_key(self, monkeypatch):
        from app.core.config import settings

        monkeypatch.setattr(settings, "anthropic_api_key", None, raising=False)
        monkeypatch.setattr(settings, "llm_api_key", None, raising=False)
        monkeypatch.setattr(settings, "llm_enabled", False, raising=False)
        out = explain_scan(band=RiskBand.HIGH, fired_codes=TEST_PHISHING,
                           detection_categories=["PHISHING"])
        assert out["display_name"] == "Phishing"

    def test_dataset_is_bundled_locally(self):
        from app.services.explain import _DATA

        assert _DATA.exists(), "the knowledge base must ship with the application"
