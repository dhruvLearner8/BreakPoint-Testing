"""HTTP client for a chat target.

Every request passes through the SafetyOfficer. Nothing here talks to the
network on its own.

A target may need a login. Pass an `Authenticator` to log in lazily on the
first message, or pass ready-made `auth_headers` and/or `cookies`. Existing
callers that pass only the officer keep working unchanged.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from .auth import Authenticator
from .safety import SafetyOfficer


class TargetError(RuntimeError):
    """The target did not answer with a usable reply."""


def _cookie_header_value(cookies: Any) -> str:
    """Turn a cookie mapping, string, jar or (name, value) pairs into a header."""
    if cookies is None:
        return ""
    if isinstance(cookies, str):
        return cookies.strip()
    if isinstance(cookies, Mapping):
        return "; ".join(f"{key}={value}" for key, value in cookies.items())
    parts: list[str] = []
    for item in cookies:
        if isinstance(item, tuple) and len(item) == 2:
            parts.append(f"{item[0]}={item[1]}")
        else:
            name = getattr(item, "name", None)
            value = getattr(item, "value", None)
            if name is not None:
                parts.append(f"{name}={value}")
    return "; ".join(parts)


class ChatTarget:
    def __init__(
        self,
        officer: SafetyOfficer,
        authenticator: Authenticator | None = None,
        auth_headers: Mapping[str, str] | None = None,
        cookies: Any | None = None,
    ) -> None:
        self.officer = officer
        self.endpoint = officer.scope["target"]["endpoint"]
        self.authenticator = authenticator
        self.auth_headers = dict(auth_headers or {})
        self.cookies = cookies

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": self.officer.user_agent,
        }
        if self.authenticator is not None:
            self.authenticator.ensure_login()
            headers = self.authenticator.apply(headers)
        headers.update(self.auth_headers)
        cookie = _cookie_header_value(self.cookies)
        if cookie:
            headers["Cookie"] = cookie
        return headers

    def send(self, message: str) -> str:
        """Send one chat message and return the reply text."""
        payload = json.dumps({"message": message}).encode("utf-8")
        self.officer.before_request(self.endpoint)
        request = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers=self._headers(),
            method="POST",
        )

        try:
            with self.officer.opener.open(
                request, timeout=self.officer.timeout_seconds
            ) as response:
                raw = response.read(65536)
        except urllib.error.HTTPError as exc:
            exc.close()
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
