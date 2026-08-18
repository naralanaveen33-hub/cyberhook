"""The full monitor path: ingest -> detect -> score device -> correlate -> alert.

This is the demo scenario, asserted end to end.
"""
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytestmark = pytest.mark.asyncio

FIXTURE = Path(__file__).resolve().parents[3] / "network-monitor" / "fixtures" / "demo_scenario.json"


def rebased_batches() -> list[dict]:
    """Shift the capture onto the current clock, exactly as the monitor does."""
    data = json.loads(FIXTURE.read_text())
    batches = data["batches"]
    last = datetime.fromisoformat(batches[-1]["collected_at"].replace("Z", "+00:00"))
    offset = datetime.now(timezone.utc) - last

    def shift(value: str) -> str:
        return (datetime.fromisoformat(value.replace("Z", "+00:00")) + offset).isoformat()

    out = []
    for batch in batches:
        b = json.loads(json.dumps(batch))
        b["batch_id"] = str(uuid.uuid4())
        b["collected_at"] = shift(b["collected_at"])
        for event in b.get("events", []):
            event["occurred_at"] = shift(event["occurred_at"])
        for bucket in b.get("traffic", []):
            bucket["bucket_start"] = shift(bucket["bucket_start"])
        out.append(b)
    return out


async def ingest_all(client, service_headers, settle=None) -> list[dict]:
    results = []
    for batch in rebased_batches():
        res = await client.post("/api/v1/internal/observations", json=batch,
                                headers=service_headers)
        assert res.status_code == 202, res.text
        results.append(res.json())
    if settle is not None:
        await settle()
    return results


class TestAuthorizationGate:
    async def test_batch_outside_the_allowlist_is_refused(self, client, service_headers):
        batch = rebased_batches()[0]
        batch["authorized_cidrs"] = ["10.0.0.0/8"]
        res = await client.post("/api/v1/internal/observations", json=batch,
                                headers=service_headers)
        assert res.status_code == 403
        assert "outside the server allowlist" in res.json()["detail"]

    async def test_service_token_is_required(self, client):
        batch = rebased_batches()[0]
        assert (await client.post("/api/v1/internal/observations", json=batch)).status_code == 401
        bad = await client.post("/api/v1/internal/observations", json=batch,
                                headers={"X-Service-Token": "wrong"})
        assert bad.status_code == 401

    async def test_user_jwt_cannot_reach_the_internal_api(self, client, admin):
        batch = rebased_batches()[0]
        res = await client.post("/api/v1/internal/observations", json=batch, headers=admin)
        assert res.status_code == 401, "a user token must not authenticate the monitor API"

    async def test_out_of_scope_device_is_skipped_not_recorded(self, client, service_headers):
        batch = rebased_batches()[0]
        batch["devices"].append({
            "mac_hash": "f" * 64, "vendor": "Elsewhere", "hostname": "not-ours",
            "ip": "8.8.8.8", "source": "arp",
        })
        res = await client.post("/api/v1/internal/observations", json=batch,
                                headers=service_headers)
        assert res.json()["skipped_out_of_scope"] == 1


class TestDetectionChain:
    async def test_devices_are_discovered(self, client, admin, service_headers, settle):
        await ingest_all(client, service_headers, settle)
        devices = (await client.get("/api/v1/devices", headers=admin)).json()
        assert len(devices) == 4
        assert {d["hostname"] for d in devices} >= {"pi-sensor", "workstation", "lab-vm"}

    async def test_new_device_has_no_baseline_and_stays_unassessable(
        self, client, admin, service_headers, settle,
    ):
        await ingest_all(client, service_headers, settle)
        devices = (await client.get("/api/v1/devices", headers=admin)).json()
        newcomer = next(d for d in devices if d["hostname"] is None)
        assert newcomer["risk_band"] == "UNKNOWN", (
            "a device with no traffic history cannot be given a confident band"
        )
        assert newcomer["is_authorized"] is False

    async def test_volume_spike_is_detected_on_a_device_with_a_baseline(
        self, client, admin, service_headers, settle,
    ):
        await ingest_all(client, service_headers, settle)
        devices = (await client.get("/api/v1/devices", headers=admin)).json()
        spiker = next(d for d in devices if d["hostname"] == "workstation")
        anomalies = (await client.get(f"/api/v1/devices/{spiker['id']}/anomalies",
                                      headers=admin)).json()
        kinds = {a["kind"] for a in anomalies}
        assert "VOLUME_SPIKE" in kinds
        spike = next(a for a in anomalies if a["kind"] == "VOLUME_SPIKE")
        assert spike["baseline_samples"] >= 20
        assert 0 < spike["confidence"] <= 1.0

    async def test_rare_destination_is_flagged(self, client, admin, service_headers, settle):
        await ingest_all(client, service_headers, settle)
        destinations = (await client.get("/api/v1/traffic/destinations?hours=200",
                                         headers=admin)).json()
        rare = [d for d in destinations if d["rare"]]
        assert any(d["dst_ip"] == "203.0.113.9" for d in rare)

    async def test_incident_is_created_from_correlated_events(
        self, client, admin, service_headers, settle,
    ):
        await ingest_all(client, service_headers, settle)
        incidents = (await client.get("/api/v1/incidents", headers=admin)).json()
        assert incidents, "the demo chain must raise at least one incident"
        incident = incidents[0]
        assert incident["event_count"] >= 2
        assert incident["correlation_rule"].startswith("rule.")
        assert incident["reference"].startswith("INC-")

    async def test_incident_events_are_labelled_potentially_related(
        self, client, admin, service_headers, settle,
    ):
        await ingest_all(client, service_headers, settle)
        incidents = (await client.get("/api/v1/incidents", headers=admin)).json()
        chain = (await client.get(f"/api/v1/incidents/{incidents[0]['id']}/events",
                                  headers=admin)).json()
        assert "does not establish causation" in chain["disclaimer"]
        for item in chain["items"]:
            assert item["relation"] == "potentially_related"
            assert item["relation_basis"] in {
                "temporal", "same_device", "same_destination", "same_subnet", "manual",
            }

    async def test_alerts_are_raised_for_the_chain(self, client, admin, service_headers, settle):
        await ingest_all(client, service_headers, settle)
        alerts = (await client.get("/api/v1/alerts", headers=admin)).json()
        assert alerts
        assert any(a["source_type"] == "incident" for a in alerts)
        assert any(a["source_type"] == "anomaly" for a in alerts)

    async def test_recommendations_are_advisory_only(self, client, admin, service_headers, settle):
        await ingest_all(client, service_headers, settle)
        incidents = (await client.get("/api/v1/incidents", headers=admin)).json()
        recs = (await client.get(f"/api/v1/incidents/{incidents[0]['id']}/recommendations",
                                 headers=admin)).json()
        assert recs
        for rec in recs:
            assert rec["is_completed"] is False
            assert rec["rationale"]


class TestIncidentDeduplication:
    async def test_reingesting_does_not_multiply_incidents(
        self, client, admin, service_headers, settle,
    ):
        await ingest_all(client, service_headers, settle)
        first = (await client.get("/api/v1/incidents", headers=admin)).json()
        await ingest_all(client, service_headers, settle)
        second = (await client.get("/api/v1/incidents", headers=admin)).json()
        assert len(second) == len(first), "a repeated observation must extend, not duplicate"


class TestReporting:
    async def test_incident_report_cites_its_evidence(self, client, admin, service_headers, settle):
        await ingest_all(client, service_headers, settle)
        incidents = (await client.get("/api/v1/incidents", headers=admin)).json()
        queued = await client.post(f"/api/v1/incidents/{incidents[0]['id']}/report?format=md",
                                   headers=admin)
        assert queued.status_code == 202

        report = (await client.get(f"/api/v1/reports/{queued.json()['report_id']}",
                                   headers=admin)).json()
        assert report["status"] == "READY"
        assert report["evidence_refs"], "a report must cite the records it was built from"
        assert "Evidence appendix" in report["content_md"]
        assert "does not establish causation" in report["content_md"]

    async def test_report_downloads_as_html(self, client, admin, service_headers, settle):
        await ingest_all(client, service_headers, settle)
        incidents = (await client.get("/api/v1/incidents", headers=admin)).json()
        queued = await client.post(f"/api/v1/incidents/{incidents[0]['id']}/report",
                                   headers=admin)
        res = await client.get(f"/api/v1/reports/{queued.json()['report_id']}/download?format=html",
                               headers=admin)
        assert res.status_code == 200
        assert res.headers["content-type"].startswith("text/html")
        assert "attachment" in res.headers["content-disposition"]
