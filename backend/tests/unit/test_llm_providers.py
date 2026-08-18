"""Provider translation. Format bugs here are invisible until a live call fails."""
import json

import pytest

from app.agent.llm import (
    AnthropicClient, LLMError, OpenAICompatibleClient, ToolCall, resolve_provider,
)

TOOLS = [{
    "name": "url_analyzer",
    "description": "Return a stored scan.",
    "input_schema": {"type": "object", "properties": {"scan_id": {"type": "string"}},
                     "required": ["scan_id"]},
}]

CONVERSATION = [
    {"role": "user", "content": "analyse scan 018f"},
    {"role": "assistant", "content": "checking",
     "tool_calls": [ToolCall(id="call_1", name="url_analyzer", arguments={"scan_id": "018f"})]},
    {"role": "tool", "tool_call_id": "call_1", "name": "url_analyzer",
     "content": '{"ok": true, "data": {}}'},
]


class TestAnthropicTranslation:
    def test_tool_results_become_user_content_blocks(self):
        out = AnthropicClient._to_anthropic(CONVERSATION)
        assert [m["role"] for m in out] == ["user", "assistant", "user"]
        result_block = out[2]["content"][0]
        assert result_block["type"] == "tool_result"
        assert result_block["tool_use_id"] == "call_1"

    def test_assistant_tool_calls_become_tool_use_blocks(self):
        out = AnthropicClient._to_anthropic(CONVERSATION)
        blocks = out[1]["content"]
        assert blocks[0]["type"] == "text"
        assert blocks[1] == {"type": "tool_use", "id": "call_1", "name": "url_analyzer",
                             "input": {"scan_id": "018f"}}

    def test_consecutive_tool_results_merge_into_one_turn(self):
        convo = [
            *CONVERSATION,
            {"role": "tool", "tool_call_id": "call_2", "name": "domain_info", "content": "{}"},
        ]
        out = AnthropicClient._to_anthropic(convo)
        # Anthropic rejects two consecutive user turns; both results share one.
        assert [m["role"] for m in out] == ["user", "assistant", "user"]
        assert len(out[2]["content"]) == 2


class TestOpenAITranslation:
    def test_roles_map_directly(self):
        out = OpenAICompatibleClient._to_openai(CONVERSATION)
        assert [m["role"] for m in out] == ["user", "assistant", "tool"]

    def test_tool_calls_are_json_encoded_arguments(self):
        out = OpenAICompatibleClient._to_openai(CONVERSATION)
        call = out[1]["tool_calls"][0]
        assert call["type"] == "function"
        assert call["function"]["name"] == "url_analyzer"
        assert json.loads(call["function"]["arguments"]) == {"scan_id": "018f"}

    def test_tool_result_carries_the_call_id(self):
        out = OpenAICompatibleClient._to_openai(CONVERSATION)
        assert out[2]["tool_call_id"] == "call_1"


@pytest.mark.asyncio
class TestOpenAIWireFormat:
    """Drive the client against a stubbed endpoint, asserting what goes out."""

    async def _run(self, monkeypatch, response_body, status=200):
        import httpx

        captured = {}

        class StubClient:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, url, json=None, headers=None):
                captured["url"] = url
                captured["payload"] = json
                captured["headers"] = headers
                return httpx.Response(status, json=response_body,
                                      request=httpx.Request("POST", url))

        monkeypatch.setattr(httpx, "AsyncClient", StubClient)
        client = OpenAICompatibleClient("key-123", "anthropic/claude-sonnet-4.6",
                                        "https://openrouter.ai/api/v1", 30.0,
                                        referer="http://localhost:8080", title="CyberSentinel")
        result = await client.complete(system="SYS", messages=CONVERSATION, tools=TOOLS,
                                       max_tokens=2000)
        return result, captured

    async def test_request_shape(self, monkeypatch):
        _, captured = await self._run(monkeypatch, {
            "choices": [{"message": {"content": "{}"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })
        assert captured["url"] == "https://openrouter.ai/api/v1/chat/completions"
        assert captured["headers"]["Authorization"] == "Bearer key-123"
        assert captured["headers"]["HTTP-Referer"] == "http://localhost:8080"

        payload = captured["payload"]
        assert payload["model"] == "anthropic/claude-sonnet-4.6"
        assert payload["messages"][0] == {"role": "system", "content": "SYS"}
        assert payload["tool_choice"] == "auto"
        # Anthropic's input_schema becomes OpenAI's function.parameters.
        assert payload["tools"][0]["function"]["parameters"] == TOOLS[0]["input_schema"]

    async def test_tool_calls_are_parsed(self, monkeypatch):
        result, _ = await self._run(monkeypatch, {
            "choices": [{"message": {"content": None, "tool_calls": [
                {"id": "call_9", "type": "function",
                 "function": {"name": "domain_info",
                              "arguments": '{"scan_id": "abc"}'}},
            ]}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 4},
        })
        assert result.wants_tools
        assert result.tool_calls[0] == ToolCall(id="call_9", name="domain_info",
                                                arguments={"scan_id": "abc"})
        assert (result.input_tokens, result.output_tokens) == (3, 4)

    async def test_malformed_arguments_do_not_crash(self, monkeypatch):
        result, _ = await self._run(monkeypatch, {
            "choices": [{"message": {"tool_calls": [
                {"id": "c", "function": {"name": "domain_info", "arguments": "not json{"}},
            ]}}],
        })
        # An empty dict reaches the tool layer, which rejects it as BAD_ARGS and
        # reports that back to the model rather than raising.
        assert result.tool_calls[0].arguments == {}

    async def test_http_error_becomes_llm_error(self, monkeypatch):
        with pytest.raises(LLMError, match="401"):
            await self._run(monkeypatch, {"error": {"message": "no credit"}}, status=401)

    async def test_error_body_without_choices_is_an_error(self, monkeypatch):
        with pytest.raises(LLMError):
            await self._run(monkeypatch, {"error": {"message": "bad model"}})

    async def test_empty_choices_is_an_error(self, monkeypatch):
        with pytest.raises(LLMError):
            await self._run(monkeypatch, {"choices": []})


class TestProviderResolution:
    def _settings(self, monkeypatch, **overrides):
        import app.agent.llm as llm
        from app.core.config import Settings

        base = {"llm_provider": "auto", "anthropic_api_key": None, "llm_api_key": None,
                "llm_base_url": None, "secret_key": "x" * 32}
        base.update(overrides)
        monkeypatch.setattr(llm, "settings", Settings(**base))

    def test_anthropic_key_alone_selects_anthropic(self, monkeypatch):
        self._settings(monkeypatch, anthropic_api_key="sk-ant")
        assert resolve_provider() == ("anthropic", "sk-ant", None)

    def test_base_url_and_generic_key_select_openai(self, monkeypatch):
        self._settings(monkeypatch, llm_api_key="sk-or",
                       llm_base_url="https://openrouter.ai/api/v1")
        provider, key, base = resolve_provider()
        assert (provider, key) == ("openai", "sk-or")
        assert base == "https://openrouter.ai/api/v1"

    def test_gateway_wins_over_a_stray_anthropic_key(self, monkeypatch):
        self._settings(monkeypatch, anthropic_api_key="sk-ant", llm_api_key="sk-or",
                       llm_base_url="https://openrouter.ai/api/v1")
        assert resolve_provider()[0] == "openai"

    def test_explicit_openai_without_base_url_is_refused(self, monkeypatch):
        self._settings(monkeypatch, llm_provider="openai", llm_api_key="sk-or")
        with pytest.raises(LLMError, match="LLM_BASE_URL"):
            resolve_provider()

    def test_no_credentials_is_refused(self, monkeypatch):
        self._settings(monkeypatch)
        with pytest.raises(LLMError, match="no LLM credentials"):
            resolve_provider()


@pytest.mark.asyncio
class TestTransientRetry:
    """A busy provider should cost a retry, not a whole analysis."""

    def _client(self):
        return OpenAICompatibleClient("k", "m", "https://x/api/v1", 5.0)

    async def _with_responses(self, monkeypatch, statuses, bodies):
        import httpx

        from app.agent import llm

        monkeypatch.setattr(llm.asyncio, "sleep", lambda _: asyncio_noop())
        calls = {"n": 0}

        class StubClient:
            def __init__(self, *a, **k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, url, json=None, headers=None):
                i = min(calls["n"], len(statuses) - 1)
                calls["n"] += 1
                return httpx.Response(statuses[i], json=bodies[i],
                                      request=httpx.Request("POST", url))

        monkeypatch.setattr(httpx, "AsyncClient", StubClient)
        return calls

    async def test_a_502_is_retried_and_can_succeed(self, monkeypatch):
        good = {"choices": [{"message": {"content": "{}"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
        calls = await self._with_responses(
            monkeypatch, [502, 200], [{"error": {"message": "upstream"}}, good])
        result = await self._client().complete(system="s", messages=[], tools=[],
                                               max_tokens=10)
        assert result.text == "{}"
        assert calls["n"] == 2

    async def test_a_402_is_not_retried(self, monkeypatch):
        calls = await self._with_responses(
            monkeypatch, [402], [{"error": {"message": "no credit"}}])
        with pytest.raises(LLMError, match="billing"):
            await self._client().complete(system="s", messages=[], tools=[], max_tokens=10)
        assert calls["n"] == 1, "a billing refusal will never succeed on retry"

    async def test_retries_are_bounded(self, monkeypatch):
        calls = await self._with_responses(
            monkeypatch, [503], [{"error": {"message": "busy"}}])
        with pytest.raises(LLMError):
            await self._client().complete(system="s", messages=[], tools=[], max_tokens=10)
        assert calls["n"] == 3


async def asyncio_noop():
    return None
