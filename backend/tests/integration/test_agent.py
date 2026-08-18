"""Agent behaviour when the LLM is unavailable, and the tool contract."""
import uuid

import pytest

pytestmark = pytest.mark.asyncio


class TestToolRegistry:
    def test_nine_tools_are_registered(self):
        from app.agent.tools import TOOL_REGISTRY

        assert len(TOOL_REGISTRY) == 9

    def test_exactly_one_tool_writes(self):
        from app.agent.tools import TOOL_REGISTRY

        writers = [name for name, spec in TOOL_REGISTRY.items() if spec.writes]
        assert writers == ["report_generator"]

    def test_every_tool_declares_a_json_schema(self):
        from app.agent.tools import TOOL_REGISTRY

        for name, spec in TOOL_REGISTRY.items():
            schema = spec.anthropic_schema()
            assert schema["name"] == name
            assert schema["description"]
            assert schema["input_schema"]["type"] == "object"

    def test_routes_only_reference_real_tools(self):
        from app.agent.prompts import ROUTES
        from app.agent.tools import TOOL_REGISTRY

        for route, tools in ROUTES.items():
            unknown = set(tools) - set(TOOL_REGISTRY)
            assert not unknown, f"{route} references unknown tools: {unknown}"


class TestToolBehaviour:
    async def test_missing_subject_returns_a_structured_error_not_an_exception(self, db):
        from app.agent.tools import TOOL_REGISTRY

        result = await TOOL_REGISTRY["url_analyzer"].fn(db, scan_id=str(uuid.uuid4()))
        assert result["ok"] is False
        assert result["error"] == "NOT_FOUND"
        assert result["data"] is None

    async def test_malformed_id_is_handled(self, db):
        from app.agent.tools import TOOL_REGISTRY

        result = await TOOL_REGISTRY["device_analyzer"].fn(db, device_id="not-a-uuid")
        assert result["ok"] is False

    async def test_incident_payload_always_carries_the_causality_note(self, db):
        from app.agent.tools import TOOL_REGISTRY

        result = await TOOL_REGISTRY["incident_db"].fn(db, limit=5)
        assert "does not establish causation" in result["data"]["causality_note"]


class TestFallbackWithoutLlm:
    """LLM is disabled in the test environment, which is the degraded path."""

    async def test_analysis_falls_back_and_is_labelled(self, client, analyst, db):
        from app.agent.runner import analyse
        from app.db.enums import ScanStatus
        from app.db.models import UrlScan
        from datetime import datetime, timezone

        scan = UrlScan(
            id=uuid.uuid4(), url="http://example.com/x", url_hash="a" * 64,
            normalised_url="http://example.com/x", scheme="http", domain="example.com",
            status=ScanStatus.COMPLETED, requested_at=datetime.now(timezone.utc),
            scoring_version="v1.0.0", risk_score=12, confidence=0.8, evidence_coverage=0.9,
        )
        db.add(scan)
        await db.flush()

        analysis = await analyse(db, "url_scan", scan.id)
        assert analysis.is_fallback is True
        assert analysis.grounding_passed is False
        assert analysis.model_name == "deterministic-fallback"
        assert "not configured" in (analysis.grounding_notes or "")

    async def test_fallback_for_an_unknown_subject_says_so(self, db):
        from app.agent.runner import analyse

        analysis = await analyse(db, "incident", uuid.uuid4())
        assert analysis.is_fallback is True
        assert "insufficient evidence" in analysis.simple_explanation.lower()

    async def test_uncertainty_level_is_derived_not_authored(self):
        from app.agent.runner import uncertainty_level

        assert uncertainty_level(0.9, 0.9) == "low"
        assert uncertainty_level(0.4, 0.9) == "high"
        assert uncertainty_level(0.8, 0.4) == "high"
        assert uncertainty_level(0.6, 0.7) == "moderate"


class TestApiSurface:
    async def test_tools_endpoint_reports_llm_state(self, client, analyst):
        res = await client.get("/api/v1/ai/tools", headers=analyst)
        assert res.status_code == 200
        body = res.json()
        assert body["llm_enabled"] is False
        assert len(body["tools"]) == 9

    async def test_investigate_rejects_an_unknown_subject_type(self, client, analyst):
        res = await client.post("/api/v1/ai/investigate", headers=analyst, json={
            "subject_type": "banana", "subject_id": str(uuid.uuid4()),
        })
        assert res.status_code == 422

    async def test_viewer_cannot_investigate(self, client):
        reg = await client.post("/api/v1/auth/register", json={
            "email": "v2@example.com", "username": "viewer2", "password": "Str0ng-Passw0rd!x",
        })
        headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
        res = await client.post("/api/v1/ai/investigate", headers=headers, json={
            "subject_type": "incident", "subject_id": str(uuid.uuid4()),
        })
        assert res.status_code == 403


class TestToolArgumentRouting:
    """Regression: the subject id was injected into every tool call.

    During an incident investigation that produced
    `device_analyzer(device_id=..., incident_id=...)`, an unexpected keyword, so
    every tool except the primary one failed with BAD_ARGS. Only the tools whose
    schema declares the parameter should receive it.
    """

    def test_only_declared_parameters_are_accepted(self):
        from app.agent.tools import TOOL_REGISTRY

        properties = TOOL_REGISTRY["device_analyzer"].input_schema["properties"]
        assert "device_id" in properties
        assert "incident_id" not in properties, (
            "device_analyzer must not accept incident_id; the runner filters on this"
        )

    async def test_unexpected_argument_is_filtered_not_fatal(self, db):
        """The filter happens in the runner, so the tool itself stays strict."""
        import uuid as _uuid

        from app.agent.tools import TOOL_REGISTRY

        spec = TOOL_REGISTRY["device_analyzer"]
        accepted = spec.input_schema.get("properties", {})
        args = {"device_id": str(_uuid.uuid4()), "incident_id": str(_uuid.uuid4())}
        filtered = {k: v for k, v in args.items() if k in accepted}

        assert filtered == {"device_id": args["device_id"]}
        result = await spec.fn(db, **filtered)
        # NOT_FOUND, not BAD_ARGS: the call itself was well formed.
        assert result["error"] == "NOT_FOUND"

    async def test_filtering_never_drops_a_required_parameter(self):
        """The runner drops undeclared arguments. It must never drop a needed one.

        `device_analyzer` genuinely requires a `device_id` that the runner does not
        know — the model reads it out of the prefetched incident payload. The
        filter has to preserve that while still removing the injected subject id.
        """
        from app.agent.prompts import ROUTES
        from app.agent.runner import _ID_ARG
        from app.agent.tools import TOOL_REGISTRY

        for subject, route in (("url_scan", "URL_EXPLANATION"),
                               ("device", "DEVICE_ASSESSMENT"),
                               ("incident", "INCIDENT_INVESTIGATION")):
            id_arg = _ID_ARG[subject]
            for name in ROUTES[route]:
                schema = TOOL_REGISTRY[name].input_schema
                accepted = schema.get("properties", {})
                required = set(schema.get("required") or [])

                # What a well-behaved model sends, plus the id the runner injects.
                model_args = {key: "value" for key in required}
                model_args[id_arg] = "subject-id"

                filtered = {k: v for k, v in model_args.items() if k in accepted}
                assert required <= set(filtered), (
                    f"{name} in {route}: filtering dropped required {required - set(filtered)}"
                )
                if id_arg not in accepted:
                    assert id_arg not in filtered, (
                        f"{name} in {route}: {id_arg} would have been passed and rejected"
                    )

    async def test_incident_prefetch_exposes_the_device_id_the_model_needs(self, db):
        """device_analyzer's id has to be reachable from the incident payload."""
        from app.agent.tools import TOOL_REGISTRY

        result = await TOOL_REGISTRY["incident_db"].fn(db, limit=1)
        assert "devices" in result["data"] or result["data"].get("incidents") is not None
