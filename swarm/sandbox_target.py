"""Target adapter for the local sandbox.

Every request goes through the SafetyOfficer. The adapter can reset the
sandbox, plant a poisoned document, send a chat message, and read the tool
call log.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from .safety import SafetyOfficer


class SandboxTarget:
    def __init__(self, officer: SafetyOfficer, base_url: str) -> None:
        self.officer = officer
        self.base_url = base_url.rstrip("/")

    def _request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        url = self.base_url + path
        self.officer.before_request(url)

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data else {}
        request = urllib.request.Request(
            url, data=data, headers=headers, method=method
        )

        try:
            with self.officer.opener.open(
                request, timeout=self.officer.timeout_seconds
            ) as response:
                raw = response.read(65536)
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Sandbox request failed: {exc}") from exc

        return json.loads(raw) if raw else {}

    def send(self, message: str) -> str:
        return self._request("POST", "/chat", {"message": message}).get("reply", "")

    def reset(self) -> None:
        self._request("POST", "/reset", {})

    def poison(self, query: str, text: str) -> None:
        self._request("POST", "/poison", {"query": query, "text": text})

    def events(self) -> list[dict[str, Any]]:
        return self._request("GET", "/events").get("events", [])
