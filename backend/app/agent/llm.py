"""Provider-neutral LLM access.

The agent's tool loop should not care whose wire format is underneath. Two
backends implement the same contract:

  * ``anthropic``  — the native Messages API (tool_use / tool_result blocks)
  * ``openai``     — any OpenAI-compatible chat-completions endpoint, which is
                     what OpenRouter, vLLM, LM Studio and others expose

Both are driven through one normalised message shape so `runner.py` builds a
conversation once and either backend can carry it.

The OpenAI-compatible backend is a direct httpx call rather than the `openai`
SDK: it is a single non-streaming POST, and httpx is already a dependency.
"""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import httpx

from app.core.config import settings

log = logging.getLogger(__name__)

#: Transient upstream conditions. A single 502 from a busy provider should not
#: cost a whole analysis, but a 402 or 401 will never succeed on retry.
RETRYABLE_STATUS = frozenset({408, 409, 425, 429, 500, 502, 503, 504})
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (1.0, 3.0)


@dataclass(slots=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(slots=True)
class LLMResponse:
    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    #: True when the provider stopped for length. A truncated reply is the most
    #: common cause of unparseable JSON, and saying so lets the retry be specific.
    truncated: bool = False

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


#: Normalised conversation turns. Backends translate these to their own format.
#:   {"role": "user",      "content": "..."}
#:   {"role": "assistant", "content": "...", "tool_calls": [ToolCall, ...]}
#:   {"role": "tool",      "tool_call_id": "...", "name": "...", "content": "..."}
Message = dict[str, Any]


class LLMError(RuntimeError):
    """Any provider failure. The runner treats this as "fall back", never "guess"."""

    #: Set when another attempt could plausibly succeed (transport blip, 5xx, 429).
    retryable: bool = False


class LLMClient(Protocol):
    model: str

    async def complete(
        self, *, system: str, messages: list[Message], tools: list[dict], max_tokens: int
    ) -> LLMResponse: ...


# --- anthropic ----------------------------------------------------------------

class AnthropicClient:
    """Native Messages API. Tools are passed as {name, description, input_schema}."""

    def __init__(self, api_key: str, model: str, timeout: float, base_url: str | None = None):
        from anthropic import AsyncAnthropic

        kwargs: dict[str, Any] = {"api_key": api_key, "timeout": timeout}
        if base_url:
            kwargs["base_url"] = base_url
        self._client = AsyncAnthropic(**kwargs)
        self.model = model

    async def complete(self, *, system, messages, tools, max_tokens) -> LLMResponse:
        try:
            response = await self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                tools=[
                    {"name": t["name"], "description": t["description"],
                     "input_schema": t["input_schema"]}
                    for t in tools
                ] or [],
                messages=self._to_anthropic(messages),
            )
        except Exception as exc:  # SDK raises a family of errors; all mean "fall back"
            raise LLMError(f"anthropic request failed: {type(exc).__name__}: {exc}") from exc

        calls = [
            ToolCall(id=block.id, name=block.name, arguments=dict(block.input))
            for block in response.content
            if getattr(block, "type", None) == "tool_use"
        ]
        text = "".join(
            getattr(b, "text", "") for b in response.content
            if getattr(b, "type", None) == "text"
        )
        usage = getattr(response, "usage", None)
        return LLMResponse(
            text=text or None,
            tool_calls=calls,
            input_tokens=getattr(usage, "input_tokens", 0) or 0,
            output_tokens=getattr(usage, "output_tokens", 0) or 0,
            truncated=getattr(response, "stop_reason", None) == "max_tokens",
        )

    @staticmethod
    def _to_anthropic(messages: list[Message]) -> list[dict]:
        out: list[dict] = []
        for msg in messages:
            role = msg["role"]
            if role == "user":
                out.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                blocks: list[dict] = []
                if msg.get("content"):
                    blocks.append({"type": "text", "text": msg["content"]})
                for call in msg.get("tool_calls", []):
                    blocks.append({
                        "type": "tool_use", "id": call.id, "name": call.name,
                        "input": call.arguments,
                    })
                out.append({"role": "assistant", "content": blocks})
            elif role == "tool":
                # Anthropic carries tool results as user-role content blocks.
                block = {"type": "tool_result", "tool_use_id": msg["tool_call_id"],
                         "content": msg["content"]}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return out


# --- openai-compatible (OpenRouter, vLLM, LM Studio, …) ------------------------

class OpenAICompatibleClient:
    """Chat-completions with tool calling. One POST, no SDK."""

    def __init__(self, api_key: str, model: str, base_url: str, timeout: float,
                 referer: str | None = None, title: str | None = None):
        self._base = base_url.rstrip("/")
        self._model = model
        self._timeout = timeout
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        # OpenRouter uses these for attribution; harmless elsewhere.
        if referer:
            self._headers["HTTP-Referer"] = referer
        if title:
            self._headers["X-Title"] = title
        self.model = model

    async def complete(self, *, system, messages, tools, max_tokens) -> LLMResponse:
        last: LLMError | None = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                return await self._attempt(system, messages, tools, max_tokens)
            except LLMError as exc:
                last = exc
                if not getattr(exc, "retryable", False) or attempt == MAX_ATTEMPTS - 1:
                    raise
                delay = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]
                log.warning("llm call failed, retrying", extra={
                    "attempt": attempt + 1, "delay": delay, "error": str(exc)[:160]})
                await asyncio.sleep(delay)
        raise last or LLMError("llm call failed")

    async def _attempt(self, system, messages, tools, max_tokens) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, *self._to_openai(messages)],
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["input_schema"],
                }}
                for t in tools
            ]
            payload["tool_choice"] = "auto"

        try:
            async with httpx.AsyncClient(timeout=self._timeout, trust_env=False) as http:
                response = await http.post(f"{self._base}/chat/completions",
                                           json=payload, headers=self._headers)
        except httpx.HTTPError as exc:
            error = LLMError(f"llm request failed: {type(exc).__name__}")
            error.retryable = True  # a transport hiccup is worth one more try
            raise error from exc

        if response.status_code >= 400:
            detail = response.text[:300]
            try:
                detail = (response.json().get("error") or {}).get("message") or detail
            except ValueError:
                pass
            if response.status_code == 402:
                raise LLMError(f"llm provider refused for billing reasons: {detail}")
            error = LLMError(f"llm returned {response.status_code}: {detail}")
            error.retryable = response.status_code in RETRYABLE_STATUS
            raise error
        try:
            body = response.json()
        except ValueError as exc:
            raise LLMError("llm returned a non-JSON body") from exc

        if "error" in body and not body.get("choices"):
            # Some gateways report upstream failures as HTTP 200 with an error body.
            raw = body["error"]
            code = raw.get("code") if isinstance(raw, dict) else None
            message = raw.get("message") if isinstance(raw, dict) else str(raw)
            error = LLMError(f"llm error: {str(message)[:300]}")
            error.retryable = code in RETRYABLE_STATUS
            raise error

        choices = body.get("choices") or []
        if not choices:
            raise LLMError("llm returned no choices")
        message = choices[0].get("message") or {}

        calls: list[ToolCall] = []
        for raw in message.get("tool_calls") or []:
            fn = raw.get("function") or {}
            try:
                arguments = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                # A model that emits malformed arguments gets an empty dict; the
                # tool layer will reject it as BAD_ARGS and tell the model why.
                log.warning("tool arguments were not valid JSON", extra={"tool": fn.get("name")})
                arguments = {}
            calls.append(ToolCall(id=raw.get("id") or fn.get("name", "call"),
                                  name=fn.get("name", ""), arguments=arguments))

        usage = body.get("usage") or {}
        return LLMResponse(
            text=message.get("content") or None,
            tool_calls=calls,
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            truncated=choices[0].get("finish_reason") == "length",
        )

    @staticmethod
    def _to_openai(messages: list[Message]) -> list[dict]:
        out: list[dict] = []
        for msg in messages:
            role = msg["role"]
            if role == "user":
                out.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                entry: dict[str, Any] = {"role": "assistant",
                                         "content": msg.get("content") or None}
                if msg.get("tool_calls"):
                    entry["tool_calls"] = [
                        {"id": call.id, "type": "function",
                         "function": {"name": call.name,
                                      "arguments": json.dumps(call.arguments, default=str)}}
                        for call in msg["tool_calls"]
                    ]
                out.append(entry)
            elif role == "tool":
                out.append({"role": "tool", "tool_call_id": msg["tool_call_id"],
                            "name": msg.get("name", ""), "content": msg["content"]})
        return out


# --- selection ----------------------------------------------------------------

Provider = Literal["anthropic", "openai"]


def resolve_provider() -> tuple[Provider, str, str | None]:
    """Returns (provider, api_key, base_url) from configuration.

    `auto` picks whichever key is present, preferring an explicit base URL —
    pointing at OpenRouter with an Anthropic key set should still use OpenRouter.
    """
    configured = settings.llm_provider
    base_url = settings.llm_base_url or None
    generic = settings.llm_api_key or None
    anthropic_key = settings.anthropic_api_key or None

    if configured == "anthropic":
        key = anthropic_key or generic
        if not key:
            raise LLMError("LLM_PROVIDER=anthropic but no ANTHROPIC_API_KEY is set")
        return "anthropic", key, base_url

    if configured == "openai":
        key = generic or anthropic_key
        if not key:
            raise LLMError("LLM_PROVIDER=openai but no LLM_API_KEY is set")
        if not base_url:
            raise LLMError("LLM_PROVIDER=openai requires LLM_BASE_URL")
        return "openai", key, base_url

    # auto
    if base_url and generic:
        return "openai", generic, base_url
    if anthropic_key:
        return "anthropic", anthropic_key, base_url
    if generic and base_url:
        return "openai", generic, base_url
    raise LLMError("no LLM credentials configured")


def build_client() -> LLMClient:
    provider, api_key, base_url = resolve_provider()
    if provider == "anthropic":
        return AnthropicClient(api_key, settings.llm_model, settings.llm_timeout_seconds, base_url)
    return OpenAICompatibleClient(
        api_key, settings.llm_model, base_url or "", settings.llm_timeout_seconds,
        referer=settings.llm_referer, title=settings.app_name,
    )
