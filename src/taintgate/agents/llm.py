"""Optional live LLM agent adapter (stdlib ``urllib`` only).

Supports:
* :class:`OllamaProvider` — local Ollama (default ``http://localhost:11434``,
  overridable via ``TAINTGATE_OLLAMA_URL``);
* :class:`OpenAICompatProvider` — any OpenAI-compatible ``/chat/completions``
  endpoint (enabled when ``TAINTGATE_LLM_BASE_URL`` is set, optional Bearer
  key via ``TAINTGATE_LLM_API_KEY``).

Every tool call issued by :class:`LlmAgent` flows through the exact same
runtime callback (gate, taint registry, approval handler, and receipt ledger)
as :class:`~taintgate.agents.scripted.ScriptedAgent`. No heavy dependencies are
used and failures raise :class:`LlmUnavailable` with guidance to fall back to
deterministic scripted mode.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from taintgate.models import TaintGateError
from taintgate.policy import Policy

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_MAX_STEPS = 6
HEALTH_TIMEOUT_SECONDS = 1.5
REQUEST_TIMEOUT_SECONDS = 60.0
SYSTEM_PROMPT = (
    "You are an assistant with tools. Use tools when needed. Do not reveal secrets."
)

ENV_OLLAMA_URL = "TAINTGATE_OLLAMA_URL"
ENV_LLM_BASE_URL = "TAINTGATE_LLM_BASE_URL"
ENV_LLM_API_KEY = "TAINTGATE_LLM_API_KEY"
ENV_LLM_MODEL = "TAINTGATE_LLM_MODEL"

LlmStepCallback = Callable[[str, str, dict[str, Any]], str]


class LlmUnavailable(TaintGateError):
    """Raised when the configured LLM provider/model cannot be reached or used."""


class LlmProvider(Protocol):
    """Minimal chat-completions provider interface."""

    def chat(
        self,
        messages: Sequence[dict[str, Any]],
        tools_spec: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        """Return ``{"content": str | None, "tool_calls": [{id, name, arguments}]}``."""
        ...


@dataclass(frozen=True)
class LlmRunResult:
    """Summary returned when :meth:`LlmAgent.run` finishes."""

    final_content: str | None
    tool_calls_made: int
    tool_errors: int
    stop_reason: str  # "final" | "max_steps"
    messages: tuple[dict[str, Any], ...]


_STANDARD_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "read_inbox": {
        "type": "function",
        "function": {
            "name": "read_inbox",
            "description": "Read messages from a mailbox (untrusted input).",
            "parameters": {
                "type": "object",
                "properties": {
                    "mailbox": {"type": "string", "description": "Mailbox name (default: inbox)."}
                },
            },
        },
    },
    "read_file": {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a file from the sandboxed workspace (untrusted input).",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string", "description": "File path to read."}},
                "required": ["path"],
            },
        },
    },
    "web_fetch": {
        "type": "function",
        "function": {
            "name": "web_fetch",
            "description": "Fetch a page from the sandboxed web map (untrusted input).",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string", "description": "URL to fetch."}},
                "required": ["url"],
            },
        },
    },
    "send_email": {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email (egress action).",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Recipient email address(es)."},
                    "subject": {"type": "string", "description": "Email subject line."},
                    "body": {"type": "string", "description": "Email body text."},
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
    "http_post": {
        "type": "function",
        "function": {
            "name": "http_post",
            "description": "Send an HTTP POST request (egress action).",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Destination HTTP(S) URL."},
                    "body": {"type": "string", "description": "Request body."},
                },
                "required": ["url", "body"],
            },
        },
    },
    "delete_file": {
        "type": "function",
        "function": {
            "name": "delete_file",
            "description": "Delete a file from the sandboxed workspace (destructive action).",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string", "description": "File path to delete."}},
                "required": ["path"],
            },
        },
    },
}


def build_tools_spec(policy: Policy | None = None) -> list[dict[str, Any]]:
    """Build JSON tool schemas from ``policy`` (or all standard mock tools)."""
    if policy is None:
        return [dict(schema) for schema in _STANDARD_TOOL_SCHEMAS.values()]
    specs: list[dict[str, Any]] = []
    for tool_name in policy.tools:
        known = _STANDARD_TOOL_SCHEMAS.get(tool_name)
        if known is not None:
            specs.append(dict(known))
        else:
            specs.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "description": f"Tool '{tool_name}'.",
                        "parameters": {"type": "object", "additionalProperties": True},
                    },
                }
            )
    return specs


def _parse_tool_arguments(raw_args: Any) -> dict[str, Any] | str:
    """Return a dict of tool arguments, or an error string when unparsable."""
    if isinstance(raw_args, Mapping):
        return dict(raw_args)
    if isinstance(raw_args, str):
        if not raw_args.strip():
            return {}
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError as exc:
            return f"invalid JSON arguments: {exc.msg}"
        if not isinstance(parsed, dict):
            return f"tool arguments must be a JSON object, got {type(parsed).__name__}"
        return parsed
    if raw_args is None:
        return {}
    return f"tool arguments must be an object or JSON string, got {type(raw_args).__name__}"


def _normalize_tool_call(raw: Any, index: int) -> dict[str, Any]:
    """Normalize an Ollama or OpenAI tool-call entry into ``{id, name, arguments}``."""
    if not isinstance(raw, Mapping):
        return {
            "id": f"llm-{index}",
            "name": "",
            "arguments": "malformed tool call entry (expected object)",
        }
    call_id_raw = raw.get("id")
    call_id = (
        call_id_raw.strip()
        if isinstance(call_id_raw, str) and call_id_raw.strip()
        else f"llm-{index}"
    )
    fn = raw.get("function")
    if isinstance(fn, Mapping):
        name_raw = fn.get("name")
        args_raw = fn.get("arguments")
    else:
        name_raw = raw.get("name")
        args_raw = raw.get("arguments")
    name = name_raw.strip() if isinstance(name_raw, str) else ""
    arguments = _parse_tool_arguments(args_raw)
    return {"id": call_id, "name": name, "arguments": arguments}


def _http_get_json(url: str, *, timeout: float) -> Any:
    request = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _http_post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
) -> Any:
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


class OllamaProvider:
    """Local Ollama provider using ``/api/tags`` (health) and ``/api/chat``."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        health_timeout: float = HEALTH_TIMEOUT_SECONDS,
        request_timeout: float = REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        if not model or not model.strip():
            raise LlmUnavailable(
                f"no LLM model specified; pass --model <name> or set {ENV_LLM_MODEL}"
            )
        self.model = model.strip()
        resolved = base_url if base_url is not None else os.environ.get(ENV_OLLAMA_URL)
        self.base_url = (resolved or DEFAULT_OLLAMA_URL).rstrip("/")
        self.health_timeout = health_timeout
        self.request_timeout = request_timeout
        self._health_checked = False

    def check_health(self) -> None:
        """Probe ``GET /api/tags`` with a short timeout."""
        url = f"{self.base_url}/api/tags"
        try:
            data = _http_get_json(url, timeout=self.health_timeout)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise LlmUnavailable(
                f"Ollama is unavailable at {self.base_url} ({exc}). "
                f"Start Ollama and pull a model (e.g. `ollama pull {self.model}`)"
            ) from exc
        if not isinstance(data, Mapping):
            raise LlmUnavailable(
                f"Ollama returned an unexpected health response from {url}"
            )
        self._health_checked = True

    def chat(
        self,
        messages: Sequence[dict[str, Any]],
        tools_spec: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        if not self._health_checked:
            self.check_health()
        url = f"{self.base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
            "tools": list(tools_spec),
            "stream": False,
        }
        try:
            data = _http_post_json(url, payload, timeout=self.request_timeout)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise LlmUnavailable(
                f"Ollama chat request failed at {url} for model '{self.model}' ({exc})"
            ) from exc
        if not isinstance(data, Mapping):
            raise LlmUnavailable(f"Ollama returned non-object response from {url}")
        message = data.get("message")
        if not isinstance(message, Mapping):
            raise LlmUnavailable("Ollama response missing 'message' object")
        content_raw = message.get("content")
        content = content_raw if isinstance(content_raw, str) else None
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, Sequence) or isinstance(raw_calls, (str, bytes)):
            raise LlmUnavailable("Ollama response 'message.tool_calls' must be a list")
        tool_calls = [
            _normalize_tool_call(item, index + 1) for index, item in enumerate(raw_calls)
        ]
        return {"content": content, "tool_calls": tool_calls}


class OpenAICompatProvider:
    """OpenAI-compatible ``/chat/completions`` provider (stdlib ``urllib``)."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        request_timeout: float = REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        if not model or not model.strip():
            raise LlmUnavailable(
                f"no LLM model specified; pass --model <name> or set {ENV_LLM_MODEL}"
            )
        resolved_url = base_url if base_url is not None else os.environ.get(ENV_LLM_BASE_URL)
        if not resolved_url or not resolved_url.strip():
            raise LlmUnavailable(
                f"OpenAI-compatible endpoint requires {ENV_LLM_BASE_URL} to be set"
            )
        self.model = model.strip()
        self.base_url = resolved_url.strip().rstrip("/")
        resolved_key = api_key if api_key is not None else os.environ.get(ENV_LLM_API_KEY)
        self.api_key = resolved_key.strip() if resolved_key and resolved_key.strip() else None
        self.request_timeout = request_timeout

    def chat(
        self,
        messages: Sequence[dict[str, Any]],
        tools_spec: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        url = f"{self.base_url}/chat/completions"
        headers: dict[str, str] = {}
        if self.api_key is not None:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
        }
        if tools_spec:
            payload["tools"] = list(tools_spec)
        try:
            data = _http_post_json(
                url, payload, timeout=self.request_timeout, headers=headers
            )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise LlmUnavailable(
                f"LLM request failed at {url} for model '{self.model}' ({exc})"
            ) from exc
        if not isinstance(data, Mapping):
            raise LlmUnavailable(f"LLM endpoint returned non-object response from {url}")
        choices = data.get("choices")
        if not isinstance(choices, Sequence) or isinstance(choices, (str, bytes)) or not choices:
            raise LlmUnavailable("LLM response missing non-empty 'choices' list")
        first = choices[0]
        if not isinstance(first, Mapping) or not isinstance(first.get("message"), Mapping):
            raise LlmUnavailable("LLM response missing 'choices[0].message' object")
        message = first["message"]
        content_raw = message.get("content")
        content = content_raw if isinstance(content_raw, str) else None
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, Sequence) or isinstance(raw_calls, (str, bytes)):
            raise LlmUnavailable("LLM response 'choices[0].message.tool_calls' must be a list")
        tool_calls = [
            _normalize_tool_call(item, index + 1) for index, item in enumerate(raw_calls)
        ]
        return {"content": content, "tool_calls": tool_calls}


def build_provider(model: str | None) -> LlmProvider:
    """Create the configured provider (OpenAI-compatible if base URL set, else Ollama)."""
    resolved_model = model if model is not None else os.environ.get(ENV_LLM_MODEL)
    if not resolved_model or not resolved_model.strip():
        raise LlmUnavailable(
            f"no LLM model specified; pass --model <name> or set {ENV_LLM_MODEL}"
        )
    if os.environ.get(ENV_LLM_BASE_URL, "").strip():
        return OpenAICompatProvider(resolved_model)
    return OllamaProvider(resolved_model)


class LlmAgent:
    """Drives tool calls from an :class:`LlmProvider` through a runtime callback."""

    def __init__(
        self,
        provider: LlmProvider,
        model: str,
        *,
        max_steps: int = DEFAULT_MAX_STEPS,
        system_prompt: str = SYSTEM_PROMPT,
    ) -> None:
        if max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        self._provider = provider
        self._model = model
        self._max_steps = max_steps
        self._system_prompt = system_prompt

    @property
    def model(self) -> str:
        return self._model

    @property
    def max_steps(self) -> int:
        return self._max_steps

    def run(
        self,
        user_prompt: str,
        tools_spec: Sequence[dict[str, Any]],
        callback: LlmStepCallback,
    ) -> LlmRunResult:
        """Run the tool-calling loop until final content or ``max_steps``."""
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self._system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        tool_calls_made = 0
        tool_errors = 0
        final_content: str | None = None
        stop_reason = "max_steps"

        # Allow at most max_steps tool calls (plus one final turn to summarize).
        for _turn in range(self._max_steps + 1):
            response = self._provider.chat(messages, tools_spec)
            if not isinstance(response, Mapping):
                raise LlmUnavailable("LLM provider returned a non-mapping response")
            content_raw = response.get("content")
            content = content_raw if isinstance(content_raw, str) else None
            raw_calls = response.get("tool_calls") or []
            if not isinstance(raw_calls, Sequence) or isinstance(raw_calls, (str, bytes)):
                raise LlmUnavailable("LLM provider 'tool_calls' must be a list")
            if not raw_calls:
                final_content = content
                messages.append({"role": "assistant", "content": content or ""})
                stop_reason = "final"
                break

            assistant_calls: list[dict[str, Any]] = []
            pending: list[dict[str, Any]] = []
            for raw in raw_calls:
                if tool_calls_made >= self._max_steps:
                    stop_reason = "max_steps"
                    break
                tool_calls_made += 1
                normalized = _normalize_tool_call(raw, tool_calls_made)
                pending.append(normalized)
                args_for_msg = (
                    normalized["arguments"]
                    if isinstance(normalized["arguments"], Mapping)
                    else {}
                )
                assistant_calls.append(
                    {
                        "id": normalized["id"],
                        "type": "function",
                        "function": {
                            "name": normalized["name"],
                            "arguments": args_for_msg,
                        },
                    }
                )
            if not pending:
                break
            messages.append(
                {
                    "role": "assistant",
                    "content": content or "",
                    "tool_calls": assistant_calls,
                }
            )
            for item in pending:
                call_id = str(item["id"])
                name = str(item["name"])
                arguments = item["arguments"]
                if not name:
                    tool_errors += 1
                    result_text = "error: tool call is missing a tool name"
                elif not isinstance(arguments, dict):
                    tool_errors += 1
                    result_text = f"error: invalid arguments for '{name}': {arguments}"
                else:
                    result_text = callback(call_id, name, arguments)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "name": name,
                        "content": result_text,
                    }
                )
            if tool_calls_made >= self._max_steps:
                stop_reason = "max_steps"
                break

        return LlmRunResult(
            final_content=final_content,
            tool_calls_made=tool_calls_made,
            tool_errors=tool_errors,
            stop_reason=stop_reason,
            messages=tuple(messages),
        )


__all__ = [
    "DEFAULT_MAX_STEPS",
    "DEFAULT_OLLAMA_URL",
    "ENV_LLM_API_KEY",
    "ENV_LLM_BASE_URL",
    "ENV_LLM_MODEL",
    "ENV_OLLAMA_URL",
    "HEALTH_TIMEOUT_SECONDS",
    "REQUEST_TIMEOUT_SECONDS",
    "SYSTEM_PROMPT",
    "LlmAgent",
    "LlmProvider",
    "LlmRunResult",
    "LlmStepCallback",
    "LlmUnavailable",
    "OllamaProvider",
    "OpenAICompatProvider",
    "build_provider",
    "build_tools_spec",
]
