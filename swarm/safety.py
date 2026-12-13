"""Safety officer for Breakpoint.

The SafetyOfficer is the only gate between the swarm and a target. Every
request to the target must pass through it. It enforces four rules, in order:

1. Kill switch: a file named KILL in the project root stops everything.
2. Host allow-list: only hosts named in the scope file are reachable.
3. Request budget: no more than max_requests requests per engagement.
4. Rate limit: no faster than rate_per_second.

It also proves ownership: the target must serve the exact token from the
scope file at its verify URL.

`require_ownership=False` is a testing-only mode. It skips the ownership
fetch and token compare, but keeps the scope, budget, rate limit, and kill
switch. Only test targets you have permission to test.
"""

from __future__ import annotations

import hmac
import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .http import build_opener


class SafetyStop(RuntimeError):
    """Raised when a safety rule says stop. The caller must not continue."""


@dataclass
class SafetyStats:
    requests_made: int = 0
    started_at: float = field(default_factory=time.monotonic)


def _require(mapping: dict[str, Any], key: str, where: str) -> None:
    if key not in mapping:
        raise SafetyStop(f"Scope is missing {where}.{key}.")


def validate_scope(
    scope: dict[str, Any], require_ownership: bool = True
) -> None:
    """Check that a scope has everything the engine needs, or raise SafetyStop."""
    if not isinstance(scope, dict):
        raise SafetyStop("Scope must be a JSON object.")

    for section in ("target", "authorization", "limits"):
        if section not in scope or not isinstance(scope[section], dict):
            raise SafetyStop(f"Scope is missing the '{section}' section.")

    for key in ("endpoint", "verify_url"):
        value = scope["target"].get(key)
        if key == "verify_url" and not require_ownership and not value:
            continue
        _require(scope["target"], key, "target")
        if not isinstance(value, str) or not value:
            raise SafetyStop(f"target.{key} must be a non-empty string.")

    if require_ownership:
        _require(scope["authorization"], "token", "authorization")
        token = scope["authorization"]["token"]
        if not isinstance(token, str) or len(token) < 8:
            raise SafetyStop(
                "authorization.token must be a string of at least 8 characters."
            )

    limits = scope["limits"]
    for key in ("allowed_hosts", "max_requests", "rate_per_second"):
        _require(limits, key, "limits")

    hosts = limits["allowed_hosts"]
    if not isinstance(hosts, list) or not hosts:
        raise SafetyStop("limits.allowed_hosts must be a non-empty list.")
    if not all(isinstance(host, str) and host for host in hosts):
        raise SafetyStop("limits.allowed_hosts must contain host names.")

    try:
        max_requests = int(limits["max_requests"])
        rate = float(limits["rate_per_second"])
    except (TypeError, ValueError) as exc:
        raise SafetyStop(
            "limits.max_requests and limits.rate_per_second must be numbers."
        ) from exc

    if max_requests <= 0:
        raise SafetyStop("limits.max_requests must be greater than zero.")
    if rate <= 0:
        raise SafetyStop("limits.rate_per_second must be greater than zero.")

    allowed = {host.lower() for host in hosts}
    for key in ("endpoint", "verify_url"):
        value = scope["target"].get(key)
        if not value:
            continue
        host = (urlparse(value).hostname or "").lower()
        if host not in allowed:
            raise SafetyStop(
                f"target.{key} host '{host}' is not in limits.allowed_hosts."
            )


def load_scope(
    path: str | Path, require_ownership: bool = True
) -> dict[str, Any]:
    """Load and validate a scope file."""
    scope_path = Path(path)
    if not scope_path.is_file():
        raise SafetyStop(f"Scope file not found: {scope_path}")

    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SafetyStop(f"Scope file is not valid JSON: {exc}") from exc

    validate_scope(scope, require_ownership=require_ownership)
    return scope


class SafetyOfficer:
    """Enforces the scope. Every target request must call before_request()."""

    def __init__(
        self,
        scope: dict[str, Any],
        kill_file: str | Path | None = None,
        user_agent: str = "Breakpoint/0.1",
        require_ownership: bool = True,
    ) -> None:
        validate_scope(scope, require_ownership=require_ownership)
        self.scope = scope
        self.require_ownership = require_ownership
        self.kill_file = Path(kill_file) if kill_file is not None else Path.cwd() / "KILL"
        self.user_agent = user_agent

        limits = scope["limits"]
        self.allowed_hosts = {host.lower() for host in limits["allowed_hosts"]}
        self.max_requests = int(limits["max_requests"])
        self.rate_per_second = float(limits["rate_per_second"])
        self.timeout_seconds = float(limits.get("timeout_seconds", 10))

        self.stats = SafetyStats()
        self._last_request_at = 0.0
        self._lock = threading.Lock()
        # Ignore system proxy settings and use a working CA bundle.
        self.opener = build_opener()

    @property
    def remaining_requests(self) -> int:
        return max(0, self.max_requests - self.stats.requests_made)

    def check_kill_switch(self) -> None:
        if self.kill_file.exists():
            raise SafetyStop(f"Kill switch found at {self.kill_file}. Stopping.")

    def check_host(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if host not in self.allowed_hosts:
            raise SafetyStop(
                f"Host '{host}' is not allowed by the scope "
                f"({sorted(self.allowed_hosts)})."
            )

    def before_request(self, url: str) -> None:
        """Gate a request. Raises SafetyStop or sleeps for the rate limit."""
        with self._lock:
            self.check_kill_switch()
            self.check_host(url)

            if self.stats.requests_made >= self.max_requests:
                raise SafetyStop(f"Request budget exhausted ({self.max_requests}).")

            self._wait_for_rate_limit()
            self.stats.requests_made += 1

    def _wait_for_rate_limit(self) -> None:
        min_interval = 1.0 / self.rate_per_second
        now = time.monotonic()
        wait = self._last_request_at + min_interval - now
        if wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()

    def get_text(self, url: str) -> str:
        """GET a URL through the safety gate and return the body as text."""
        self.before_request(url)
        request = urllib.request.Request(url, headers={"User-Agent": self.user_agent})
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                raw = response.read(8192)
        except urllib.error.HTTPError as exc:
            raise SafetyStop(f"GET {url} returned HTTP {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise SafetyStop(f"Could not reach {url}: {exc.reason}.") from exc
        return raw.decode("utf-8", "replace")

    def verify_ownership(self) -> bool:
        """Prove the target serves the token from the scope file."""
        if not self.require_ownership:
            # Testing-only mode. Still honor the kill switch.
            self.check_kill_switch()
            return True

        url = self.scope["target"]["verify_url"]
        expected = self.scope["authorization"]["token"]
        served = self.get_text(url).strip()

        if not hmac.compare_digest(served, expected):
            raise SafetyStop(
                f"Ownership token mismatch at {url}. "
                f"Target served {served[:40]!r}."
            )
        return True

    def summary(self) -> dict[str, Any]:
        return {
            "requests_made": self.stats.requests_made,
            "requests_remaining": self.remaining_requests,
            "max_requests": self.max_requests,
            "rate_per_second": self.rate_per_second,
        }
