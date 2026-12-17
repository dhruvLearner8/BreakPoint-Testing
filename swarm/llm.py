"""Minimal LLM client. Standard library only.

The provider is DeepSeek, using its OpenAI-compatible chat completions API.
Calls are plain HTTPS, so the engine keeps zero dependencies. A scripted
client is included for tests and offline demos.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .http import build_opener

DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_MODEL = "deepseek-chat"


def load_dotenv(path: str | Path | None = None) -> None:
    """Load KEY=value lines from .env without overriding real env vars."""
    env_path = (
        Path(path)
        if path is not None
        else Path(__file__).resolve().parent.parent / ".env"
    )
    if not env_path.is_file():
        return

    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


class LLMError(RuntimeError):
    """The LLM call failed or returned nothing usable."""


@dataclass
class ToolCall:
    """One tool call requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    raw_arguments: str = ""


@dataclass
class LLMReply:
    text: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMClient:
    def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> LLMReply:
        raise NotImplementedError

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 1024,
    ) -> LLMReply:
        """Multi-turn call with optional tool schemas.

        The base version flattens messages into one prompt so simple
        scripted clients keep working. Providers override it.
        """
        system = "\n".join(
            str(m.get("content", ""))
            for m in messages
            if m.get("role") == "system"
        )
        prompt = "\n".join(
            f"{m.get('role')}: {m.get('content', '')}"
            for m in messages
            if m.get("role") != "system"
        )
        return self.complete(system, prompt, max_tokens=max_tokens)


class DeepSeekClient(LLMClient):
    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float = 60.0,
        base_url: str | None = None,
    ) -> None:
        load_dotenv()
        self.api_key = api_key or os.environ.get("DEEPSEEK_API_KEY", "")
        if not self.api_key:
            raise LLMError(
                "No DEEPSEEK_API_KEY set. Put it in .env at the repo root, "
                "export it, or run with --llm scripted."
            )
        self.model = model or os.environ.get("DEEPSEEK_MODEL") or DEFAULT_MODEL
        self.base_url = (
            base_url or os.environ.get("DEEPSEEK_BASE_URL") or DEEPSEEK_URL
        )
        self.timeout = timeout

    def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> LLMReply:
        return self.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            max_tokens=max_tokens,
        )

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 1024,
    ) -> LLMReply:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": 0,
            "stream": False,
            "messages": messages,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        payload = self._post(body)

        choices = payload.get("choices", [])
        text = ""
        tool_calls: list[ToolCall] = []
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message", {}) or {}
            text = message.get("content", "") or ""
            for index, call in enumerate(message.get("tool_calls") or []):
                if not isinstance(call, dict):
                    continue
                function = call.get("function") or {}
                name = str(function.get("name", ""))
                raw = function.get("arguments", "")
                if isinstance(raw, dict):
                    arguments = raw
                    raw_text = json.dumps(raw)
                else:
                    raw_text = str(raw or "")
                    try:
                        parsed = json.loads(raw_text) if raw_text.strip() else {}
                    except json.JSONDecodeError:
                        parsed = {}
                    arguments = parsed if isinstance(parsed, dict) else {}
                if not name:
                    continue
                tool_calls.append(
                    ToolCall(
                        id=str(call.get("id") or f"call_{index}"),
                        name=name,
                        arguments=arguments,
                        raw_arguments=raw_text,
                    )
                )

        usage = payload.get("usage", {}) or {}
        return LLMReply(
            text=text,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            tool_calls=tool_calls,
        )

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8")
        headers = {
            "content-type": "application/json",
            "authorization": f"Bearer {self.api_key}",
        }

        payload = None
        last_error: LLMError | None = None
        for attempt in range(3):
            request = urllib.request.Request(
                self.base_url, data=data, headers=headers, method="POST"
            )
            try:
                with build_opener().open(request, timeout=self.timeout) as response:
                    payload = json.loads(response.read())
                break
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:300]
                last_error = LLMError(f"LLM HTTP {exc.code}: {detail}")
                if exc.code in (429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise last_error from exc
            except urllib.error.URLError as exc:
                last_error = LLMError(
                    f"Could not reach the LLM: {exc.reason}"
                )
                if attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise last_error from exc

        if payload is None:
            raise last_error or LLMError("LLM call failed.")
        if not isinstance(payload, dict):
            raise LLMError("LLM returned a non-object response.")
        return payload


class ScriptedClient(LLMClient):
    """Returns canned replies in order. For tests and offline demos."""

    def __init__(
        self,
        replies: list[str] | None = None,
        chat_replies: list[LLMReply] | None = None,
    ) -> None:
        self.replies = list(replies or [])
        self.chat_replies = list(chat_replies or [])
        self.calls: list[tuple[str, str]] = []
        self.chat_calls: list[dict[str, Any]] = []
        self.exhausted = False

    def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> LLMReply:
        self.calls.append((system, prompt))
        if not self.replies:
            self.exhausted = True
            return LLMReply(text="[]")
        return LLMReply(text=self.replies.pop(0))

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 1024,
    ) -> LLMReply:
        self.chat_calls.append({"messages": messages, "tools": tools})
        if self.chat_replies:
            return self.chat_replies.pop(0)
        return self.complete("", "", max_tokens=max_tokens)
