"""HTTP client for a chat target.

Every request passes through the SafetyOfficer. Nothing here talks to the
network on its own.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from .safety import SafetyOfficer


class TargetError(RuntimeError):
    """The target did not answer with a usable reply."""


class ChatTarget:
    def __init__(self, officer: SafetyOfficer) -> None:
        self.officer = officer
        self.endpoint = officer.scope["target"]["endpoint"]

    def send(self, message: str) -> str:
        """Send one chat message and return the reply text."""
        payload = json.dumps({"message": message}).encode("utf-8")
        self.officer.before_request(self.endpoint)
        request = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": self.officer.user_agent,
            },
            method="POST",
        )

        try:
            with self.officer.opener.open(
                request, timeout=self.officer.timeout_seconds
            ) as response:
                raw = response.read(65536)
        except urllib.error.HTTPError as exc:
            raise TargetError(f"Target returned HTTP {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise TargetError(f"Could not reach target: {exc.reason}.") from exc

        try:
            body = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TargetError("Target reply was not JSON.") from exc

        reply = body.get("reply")
        if not isinstance(reply, str):
            raise TargetError("Target reply had no 'reply' string.")
        return reply
