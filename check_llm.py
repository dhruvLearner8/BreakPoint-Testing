#!/usr/bin/env python3
"""Check the LLM key with one tiny call.

Run from the repo root:
    python3 check_llm.py
"""

from __future__ import annotations

import os

from swarm.llm import DeepSeekClient, LLMError, load_dotenv


def main() -> int:
    load_dotenv()

    key = os.environ.get("DEEPSEEK_API_KEY", "")
    base_url = os.environ.get(
        "DEEPSEEK_BASE_URL", "https://api.deepseek.com/chat/completions"
    )
    model = os.environ.get("DEEPSEEK_MODEL", "deepseek-chat")

    print(f"Key set: {bool(key)}  length: {len(key)}")
    print(f"Base URL: {base_url}")
    print(f"Model: {model}")

    try:
        client = DeepSeekClient()
        reply = client.complete(
            "You are a test.", "Reply with exactly: OK", max_tokens=10
        )
    except LLMError as exc:
        print(f"FAIL: {exc}")
        return 2

    print(f"OK: {reply.text!r}")
    print(f"Tokens: {reply.input_tokens} in, {reply.output_tokens} out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
