"""End-to-end agent loop against a scripted model.

Exercises the real path — prefetch, tool dispatch, argument filtering, grounding,
persistence — without contacting a provider. The scripted replies mirror what a
live OpenRouter call actually returned during development, including quoting
timestamps back out of the evidence, which is what previously broke the guard.
"""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.agent.llm import LLMResponse, ToolCall
from app.db.enums import AnomalyKind, DeviceStatus, IncidentStatus, Severity

pytestmark = pytest.mark.asyncio


class ScriptedClient:
    """Returns queued responses in order and records what it was sent."""

    model = "scripted/model"

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls: list[dict] = []

    async def complete(self, *, system, messages, tools, max_tokens):
        self.calls.append({"system": system, "messages": list(messages),
                           "tools": tools, "max_tokens": max_tokens})
        if not self._responses:
            raise AssertionError("the agent asked for more turns than were scripted")
        return self._responses.pop(0)


@pytest.fixture
async def incident_fixture(db):
    """A device, an anomaly and an incident that links them."""
    from app.db.models import Anomaly, Device, Incident, IncidentEvent

    now = datetime.now(timezone.utc)
    device = Device(
        id=uuid.uuid4(), mac_hash="d" * 64, vendor="Espressif", hostname=None,
        status=DeviceStatus.ACTIVE, is_authorized=False,
        first_seen_at=now - timedelta(hours=1), last_seen_at=now,
    )
    db.add(device)
    await db.flush()

    anomaly = Anomaly(
        id=uuid.uuid4(), device_id=device.id, kind=AnomalyKind.VOLUME_SPIKE,
        severity=Severity.HIGH, detected_at=now, window_start=now - timedelta(minutes=15),
        window_end=now, observed_value=4_120_399_100, baseline_value=223_387,
        deviation_sigma=50, threshold_used=3, detector="detector.volume.zscore",
        baseline_samples=28, confidence=0.56,
        description="Egress volume over 50.0 sigma above the 7-day baseline",
        created_at=now,
    )
    db.add(anomaly)

    incident = Incident(
        id=uuid.uuid4(), reference="INC-2026-0001",
        title="Unrecognised device present alongside anomalous network activity",
        status=IncidentStatus.OPEN, severity=Severity.HIGH, risk_score=68, confidence=0.29,
        correlation_rule="rule.newdevice_anomaly", correlation_key="k",
        summary="Potentially related events.", primary_device_id=device.id,
        event_count=1, first_event_at=now - timedelta(minutes=6), last_event_at=now,
    )
    db.add(incident)
    await db.flush()

    db.add(IncidentEvent(
        id=uuid.uuid4(), incident_id=incident.id, source_type="anomaly",
        source_id=anomaly.id, occurred_at=now, sequence_no=1,
        relation="potentially_related", relation_basis="same_device",
        relation_score=0.884, created_at=now,
    ))
    await db.flush()
    return {"device": device, "anomaly": anomaly, "incident": incident, "now": now}


def grounded_reply(incident_id, anomaly_id, when) -> LLMResponse:
    """A well-behaved answer: hedged, cited, and quoting a timestamp from evidence."""
    payload = {
        "simple_explanation": (
            "A device the network does not recognise appeared, and around the same time an "
            "unusually large amount of data left the network. These events are potentially "
            "related. Ask whether that device is expected before doing anything else."
        ),
        "technical_details": (
            f"Incident INC-2026-0001, severity HIGH, score 68, confidence 0.29 "
            f"[incident:{incident_id}].\n"
            f"At {when.strftime('%H:%M')} a possible egress anomaly was recorded: observed "
            f"4120399100 bytes against a baseline of 223387, a deviation of 50 sigma over 28 "
            f"samples, confidence 0.56 [anomaly:{anomaly_id}].\n"
            "The grouping is temporal and entity-based; these are potentially related events."
        ),
        "evidence_refs": [
            {"type": "incident", "id": str(incident_id)},
            {"type": "anomaly", "id": str(anomaly_id), "code": "VOLUME_SPIKE"},
        ],
        "unavailable": [],
    }
    return LLMResponse(text=json.dumps(payload), input_tokens=1200, output_tokens=300)


class TestGroundedRun:
    async def test_a_well_formed_answer_is_stored_as_a_real_analysis(
        self, db, incident_fixture, monkeypatch,
    ):
        import app.agent.runner as runner

        fixture = incident_fixture
        client = ScriptedClient([grounded_reply(
            fixture["incident"].id, fixture["anomaly"].id, fixture["now"])])
        monkeypatch.setattr("app.agent.llm.build_client", lambda: client)
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        analysis = await runner.analyse(db, "incident", fixture["incident"].id)

        assert analysis.is_fallback is False, analysis.grounding_notes
        assert analysis.grounding_passed is True, analysis.grounding_notes
        assert analysis.model_name != "deterministic-fallback"
        assert len(analysis.evidence_refs) == 2
        assert analysis.input_tokens == 1200

    async def test_the_model_is_given_the_tools_and_the_prefetched_evidence(
        self, db, incident_fixture, monkeypatch,
    ):
        import app.agent.runner as runner

        fixture = incident_fixture
        client = ScriptedClient([grounded_reply(
            fixture["incident"].id, fixture["anomaly"].id, fixture["now"])])
        monkeypatch.setattr("app.agent.llm.build_client", lambda: client)
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        await runner.analyse(db, "incident", fixture["incident"].id)

        sent = client.calls[0]
        assert "NO FABRICATION" in sent["system"]
        assert {t["name"] for t in sent["tools"]} == set(runner.ROUTES["INCIDENT_INVESTIGATION"])
        # The incident was prefetched, so the model starts grounded.
        assert "INC-2026-0001" in sent["messages"][0]["content"]


class TestToolLoop:
    async def test_subject_id_is_not_injected_into_tools_that_reject_it(
        self, db, incident_fixture, monkeypatch,
    ):
        """The bug a live run exposed: every non-primary tool failed with BAD_ARGS."""
        import app.agent.runner as runner

        fixture = incident_fixture
        first = LLMResponse(tool_calls=[ToolCall(
            id="call_1", name="device_analyzer",
            arguments={"device_id": str(fixture["device"].id)},
        )])
        client = ScriptedClient([first, grounded_reply(
            fixture["incident"].id, fixture["anomaly"].id, fixture["now"])])
        monkeypatch.setattr("app.agent.llm.build_client", lambda: client)
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        analysis = await runner.analyse(db, "incident", fixture["incident"].id)

        device_calls = [c for c in analysis.tool_calls if c["tool"] == "device_analyzer"]
        assert device_calls, "device_analyzer was never dispatched"
        assert device_calls[0]["ok"] is True, device_calls[0]
        assert "incident_id" not in device_calls[0]["args"]
        assert analysis.grounding_passed is True

    async def test_a_tool_outside_the_route_is_refused_to_the_model(
        self, db, incident_fixture, monkeypatch,
    ):
        import app.agent.runner as runner

        fixture = incident_fixture
        first = LLMResponse(tool_calls=[ToolCall(
            id="call_1", name="report_generator",
            arguments={"kind": "INCIDENT", "title": "x"},
        )])
        client = ScriptedClient([first, grounded_reply(
            fixture["incident"].id, fixture["anomaly"].id, fixture["now"])])
        monkeypatch.setattr("app.agent.llm.build_client", lambda: client)
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        analysis = await runner.analyse(db, "incident", fixture["incident"].id)

        refused = [c for c in analysis.tool_calls if c["tool"] == "report_generator"]
        assert refused and refused[0]["error"] == "TOOL_NOT_PERMITTED"
        # Refusal is data for the model, not an exception.
        assert analysis.grounding_passed is True


class TestDegradation:
    async def test_unparseable_json_is_retried_once_then_falls_back(
        self, db, incident_fixture, monkeypatch,
    ):
        import app.agent.runner as runner

        fixture = incident_fixture
        broken = LLMResponse(text='{"simple_explanation": "truncated mid', truncated=True)
        client = ScriptedClient([broken, grounded_reply(
            fixture["incident"].id, fixture["anomaly"].id, fixture["now"])])
        monkeypatch.setattr("app.agent.llm.build_client", lambda: client)
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        analysis = await runner.analyse(db, "incident", fixture["incident"].id)

        assert analysis.grounding_passed is True, "the retry should have recovered"
        retry_prompt = client.calls[1]["messages"][-1]["content"]
        assert "truncated" in retry_prompt

    async def test_a_provider_failure_degrades_to_the_deterministic_summary(
        self, db, incident_fixture, monkeypatch,
    ):
        import app.agent.runner as runner
        from app.agent.llm import LLMError

        class DeadClient:
            model = "dead"

            async def complete(self, **kwargs):
                raise LLMError("llm provider refused for billing reasons: out of credit")

        monkeypatch.setattr("app.agent.llm.build_client", lambda: DeadClient())
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        analysis = await runner.analyse(db, "incident", incident_fixture["incident"].id)

        assert analysis.is_fallback is True
        assert analysis.model_name == "deterministic-fallback"
        # The operator still gets the chain, not an apology.
        assert "INC-2026-0001" in analysis.technical_details
        assert "potentially related" in analysis.technical_details

    async def test_fabricated_output_is_rejected_and_never_shown_as_ai(
        self, db, incident_fixture, monkeypatch,
    ):
        import app.agent.runner as runner

        fixture = incident_fixture
        liar = LLMResponse(text=json.dumps({
            "simple_explanation": "This device is confirmed malicious and the attacker is known.",
            "technical_details": f"The device sent 9999999 packets to 8.8.8.8 "
                                 f"[incident:{fixture['incident'].id}].",
            "evidence_refs": [{"type": "incident", "id": str(fixture["incident"].id)}],
        }))
        client = ScriptedClient([liar, liar])
        monkeypatch.setattr("app.agent.llm.build_client", lambda: client)
        monkeypatch.setattr(runner.settings, "llm_enabled", True, raising=False)
        monkeypatch.setattr(runner.settings, "anthropic_api_key", "test-key", raising=False)

        analysis = await runner.analyse(db, "incident", fixture["incident"].id)

        assert analysis.is_fallback is True
        assert analysis.grounding_passed is False
        assert "overclaiming" in (analysis.grounding_notes or "")
        assert "9999999" not in analysis.technical_details
