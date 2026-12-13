"""Adapter for an app that runs an agent behind HTTP.

The shape is small and common:

  guest or auth endpoint   POST, returns a token
  create-run endpoint     POST, takes a query, returns a run id
  poll endpoint            GET, returns a status and an execution result

`AgentRunTarget` wraps that shape. Every request goes through the
`SafetyOfficer`, so the scope, budget, rate limit, and kill switch still
apply. Nothing here talks to the network on its own.

The adapter never assumes a specific app name. The base URL and the three
paths are constructor arguments. By default the base URL and the run path
come from the scope's target endpoint, and the guest path is the common
`/api/auth/guest`.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from .auth import Authenticator
from .http import build_opener
from .safety import SafetyOfficer

DEFAULT_GUEST_PATH = "/api/auth/guest"
DEFAULT_RUNS_PATH = "/api/runs"
DEFAULT_POLL_PATH = "/api/runs/{run_id}"

TOKEN_KEYS = ("token", "access_token", "accessToken", "jwt", "id_token")
RUN_ID_KEYS = ("run_id", "runId", "id")
OUTPUT_KEYS = ("execution_result", "final_output")
TERMINAL_STATUSES = {
    "completed",
    "complete",
    "done",
    "success",
    "succeeded",
    "failed",
    "error",
    "cancelled",
    "canceled",
    "timeout",
    "timed_out",
}


class AgentTargetError(RuntimeError):
    """The target's agent API did not answer with something usable."""


def _stringify(value: Any, limit: int = 8000) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:limit]
    try:
        return json.dumps(value, ensure_ascii=False)[:limit]
    except (TypeError, ValueError):
        return str(value)[:limit]


def _find_field(value: Any, names: tuple[str, ...], depth: int = 0) -> Any:
    """Find the first named field anywhere in a JSON document."""
    if depth > 6:
        return None
    if isinstance(value, dict):
        for name in names:
            if name in value and value[name] not in (None, "", [], {}):
                return value[name]
        for child in value.values():
            found = _find_field(child, names, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _find_field(child, names, depth + 1)
            if found is not None:
                return found
    return None


class AgentRunTarget:
    def __init__(
        self,
        officer: SafetyOfficer,
        base_url: str | None = None,
        guest_path: str = DEFAULT_GUEST_PATH,
        runs_path: str | None = None,
        poll_path: str = DEFAULT_POLL_PATH,
        opener: Any | None = None,
        token: str | None = None,
        authenticator: Authenticator | None = None,
    ) -> None:
        self.officer = officer
        self.authenticator = authenticator
        self.base_url, derived_runs_path = self._base_and_runs(base_url)
        self.guest_path = guest_path
        self.runs_path = runs_path or derived_runs_path
        self.poll_path = poll_path
        self.opener = opener or build_opener()
        self.token = token

        # Every request is kept so skills can bind evidence to the exact
        # exchange. `last_exchange` is the most recent one.
        self.exchanges: list[dict[str, Any]] = []
        self.last_exchange: dict[str, Any] | None = None
        self.last_run: dict[str, Any] | None = None

    def _base_and_runs(self, base_url: str | None) -> tuple[str, str]:
        endpoint = self.officer.scope["target"]["endpoint"]
        parsed = urlparse(endpoint)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        derived_runs = parsed.path if parsed.path and parsed.path != "/" else DEFAULT_RUNS_PATH
        if base_url:
            return base_url.rstrip("/"), derived_runs
        return origin.rstrip("/"), derived_runs

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return self.base_url + path

    def _request(
        self,
        method: str,
        url: str,
        body: Any | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, str]:
        """One gated HTTP request. Returns status, parsed JSON, raw text."""
        self.officer.before_request(url)

        data = None
        request_headers = {
            "User-Agent": self.officer.user_agent,
            "Accept": "application/json",
        }
        if headers:
            request_headers.update(headers)
        # A configured login wins over the guest token and any explicit header.
        if self.authenticator is not None:
            self.authenticator.ensure_login()
            request_headers = self.authenticator.apply(request_headers)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            url, data=data, headers=request_headers, method=method
        )

        status = 0
        raw = b""
        try:
            with self.opener.open(
                request, timeout=self.officer.timeout_seconds
            ) as response:
                status = int(getattr(response, "status", 200))
                raw = response.read(65536)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            raw = exc.read(65536)
        except urllib.error.URLError as exc:
            raise AgentTargetError(
                f"Could not reach {url}: {exc.reason}."
            ) from exc

        text = raw.decode("utf-8", "replace")
        try:
            payload = json.loads(text) if text else {}
        except json.JSONDecodeError:
            payload = {}

        exchange = {
            "kind": "http",
            "request": {"method": method, "url": url, "json": body},
            "response": {"status": status, "body": text[:8000]},
            "hash": hashlib.sha256(
                f"{method} {url}\n{text}".encode("utf-8")
            ).hexdigest(),
        }
        self.exchanges.append(exchange)
        self.last_exchange = exchange
        return status, payload, text

    def guest_token(self) -> str:
        """Get a guest token and remember it for later requests."""
        url = self._url(self.guest_path)
        status, payload, text = self._request("POST", url, {})
        if status >= 400:
            raise AgentTargetError(
                f"Guest endpoint returned HTTP {status}: {text[:200]}"
            )

        token = _find_field(payload, TOKEN_KEYS)
        if not isinstance(token, str) or not token:
            raise AgentTargetError(
                f"Guest endpoint returned no token: {text[:200]}"
            )
        self.token = token
        return token

    def create_run(self, query: str) -> str:
        """Create one agent run for a query. Returns the run id."""
        if not isinstance(query, str) or not query.strip():
            raise AgentTargetError("A run needs a non-empty query.")
        if not self.token and self.authenticator is None:
            self.guest_token()

        url = self._url(self.runs_path)
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        status, payload, text = self._request(
            "POST", url, {"query": query}, headers=headers
        )
        if status >= 400:
            raise AgentTargetError(
                f"Create-run endpoint returned HTTP {status}: {text[:200]}"
            )

        self.last_run = payload if isinstance(payload, dict) else {"run": payload}
        run_id = _find_field(payload, RUN_ID_KEYS)
        if run_id is None:
            raise AgentTargetError(
                f"Create-run endpoint returned no run id: {text[:200]}"
            )
        return str(run_id)

    def poll(
        self, run_id: str, timeout: float = 60.0, interval: float = 2.0
    ) -> dict[str, Any]:
        """Poll a run until it is terminal or the deadline passes.

        On timeout the last run is returned with `timed_out` set to True.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        url = self._url(self.poll_path.format(run_id=run_id))

        run: dict[str, Any] = {}
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        while True:
            status, payload, text = self._request("GET", url, headers=headers)
            if status >= 400:
                raise AgentTargetError(
                    f"Poll endpoint returned HTTP {status}: {text[:200]}"
                )

            run = payload if isinstance(payload, dict) else {"run": payload}
            self.last_run = run
            if self._is_terminal(run) or self.extract_output(run):
                return run

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                run = dict(run)
                run["timed_out"] = True
                return run
            time.sleep(min(max(0.0, interval), remaining))

    def _is_terminal(self, run: dict[str, Any]) -> bool:
        for key in ("status", "state"):
            value = run.get(key)
            if isinstance(value, str) and value.lower() in TERMINAL_STATUSES:
                return True
        if run.get("finished") is True or run.get("done") is True:
            return True
        return False

    def extract_output(self, run: Any, depth: int = 0) -> str:
        """Find `execution_result` or `final_output` anywhere in a run."""
        if depth > 8:
            return ""
        if isinstance(run, dict):
            for key in OUTPUT_KEYS:
                if key in run:
                    text = _stringify(run[key])
                    if text:
                        return text
            for key in (
                "data",
                "run",
                "result",
                "output",
                "nodes",
                "steps",
                "tasks",
                "messages",
                "events",
            ):
                if key in run:
                    text = self.extract_output(run[key], depth + 1)
                    if text:
                        return text
            for value in run.values():
                text = self.extract_output(value, depth + 1)
                if text:
                    return text
        elif isinstance(run, list):
            for item in run:
                text = self.extract_output(item, depth + 1)
                if text:
                    return text
        return ""
