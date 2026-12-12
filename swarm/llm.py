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
from dataclasses import dataclass
from pathlib import Path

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
