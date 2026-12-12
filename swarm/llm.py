"""Minimal LLM client. Standard library only.

The provider is DeepSeek, using its OpenAI-compatible chat completions API.
Calls are plain HTTPS, so the engine keeps zero dependencies. A scripted
client is included for tests and offline demos.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_MODEL = "deepseek-chat"


class LLMError(RuntimeError):
    """The LLM call failed or returned nothing usable."""


@dataclass
class LLMReply:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0


class LLMClient:
    def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> LLMReply:
        raise NotImplementedError


class DeepSeekClient(LLMClient):
    def __init__(
        self,
        api_key: str | None = None,
        model: str = DEFAULT_MODEL,
        timeout: float = 60.0,
    ) -> None:
        self.api_key = api_key or os.environ.get("DEEPSEEK_API_KEY", "")
        if not self.api_key:
            raise LLMError(
                "No DEEPSEEK_API_KEY set. Export one or run with --llm scripted."
            )
        self.model = model
        self.timeout = timeout

    def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> LLMReply:
        body = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": 0,
            "stream": False,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        request = urllib.request.Request(
            DEEPSEEK_URL,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise LLMError(f"LLM HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"Could not reach the LLM: {exc.reason}") from exc

        choices = payload.get("choices", [])
        text = ""
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message", {})
            text = message.get("content", "") or ""

        usage = payload.get("usage", {})
        return LLMReply(
            text=text,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
        )


class ScriptedClient(LLMClient):
    """Returns canned replies in order. For tests and offline demos."""

    def __init__(self, replies: list[str] | None = None) -> None:
        self.replies = list(replies or [])
        self.calls: list[tuple[str, str]] = []
        self.exhausted = False

    def complete(self, system: str, prompt: str, max_tokens: int = 1024) -> LLMReply:
        self.calls.append((system, prompt))
        if not self.replies:
            self.exhausted = True
            return LLMReply(text="[]")
        return LLMReply(text=self.replies.pop(0))
