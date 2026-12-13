"""Tests for the safety officer and scope loading."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.safety import SafetyOfficer, SafetyStop, load_scope, validate_scope  # noqa: E402

TOKEN = "test-token-12345678"


class _TokenHandler(BaseHTTPRequestHandler):
    token = TOKEN

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/.well-known/ownership.txt":
            body = self.token.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


@contextmanager
def token_server(token: str = TOKEN):
    handler = type("Handler", (_TokenHandler,), {"token": token})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def make_scope(port: int, token: str = TOKEN, **limit_overrides):
    limits = {
        "allowed_hosts": ["127.0.0.1"],
        "max_requests": 10,
        "rate_per_second": 1000,
        "timeout_seconds": 5,
    }
    limits.update(limit_overrides)
    return {
        "target": {
            "endpoint": f"http://127.0.0.1:{port}/chat",
            "verify_url": f"http://127.0.0.1:{port}/.well-known/ownership.txt",
        },
        "authorization": {"token": token},
        "limits": limits,
    }


class SafetyOfficerTests(unittest.TestCase):
    def missing_kill_file(self) -> Path:
        return ROOT / "KILL.does-not-exist"

    def test_verify_ownership_succeeds(self) -> None:
        with token_server() as port:
            officer = SafetyOfficer(make_scope(port), kill_file=self.missing_kill_file())
            self.assertTrue(officer.verify_ownership())
            self.assertEqual(officer.stats.requests_made, 1)

    def test_verify_ownership_wrong_token(self) -> None:
        with token_server("a-different-token") as port:
            officer = SafetyOfficer(make_scope(port), kill_file=self.missing_kill_file())
            with self.assertRaises(SafetyStop):
                officer.verify_ownership()

    def test_unreachable_target_stops(self) -> None:
        scope = make_scope(1)
        officer = SafetyOfficer(scope, kill_file=self.missing_kill_file())
        with self.assertRaises(SafetyStop):
            officer.verify_ownership()

    def test_host_allow_list_rejects_other_hosts(self) -> None:
        with token_server() as port:
            officer = SafetyOfficer(make_scope(port), kill_file=self.missing_kill_file())
            with self.assertRaises(SafetyStop):
                officer.before_request("http://evil.example.com/")

    def test_budget_exhaustion_stops(self) -> None:
        with token_server() as port:
            scope = make_scope(port, max_requests=1)
            officer = SafetyOfficer(scope, kill_file=self.missing_kill_file())
            url = scope["target"]["verify_url"]
            officer.before_request(url)
            self.assertEqual(officer.remaining_requests, 0)
            with self.assertRaises(SafetyStop):
                officer.before_request(url)

    def test_kill_switch_stops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, token_server() as port:
            kill = Path(tmp) / "KILL"
            kill.write_text("stop", encoding="utf-8")
            officer = SafetyOfficer(make_scope(port), kill_file=kill)
            with self.assertRaises(SafetyStop):
                officer.verify_ownership()
            self.assertEqual(officer.stats.requests_made, 0)

    def test_rate_limit_waits_between_requests(self) -> None:
        with token_server() as port:
            scope = make_scope(port, rate_per_second=50)
            officer = SafetyOfficer(scope, kill_file=self.missing_kill_file())
            url = scope["target"]["verify_url"]
            started = time.monotonic()
            officer.before_request(url)
            officer.before_request(url)
            self.assertGreaterEqual(time.monotonic() - started, 0.015)

    # -- testing-only skip mode ------------------------------------------

    def test_skip_ownership_skips_fetch_and_token_compare(self) -> None:
        # Port 1 is not listening, so any fetch would fail.
        scope = make_scope(1)
        scope["target"]["verify_url"] = ""
        scope["authorization"] = {}
        officer = SafetyOfficer(
            scope,
            kill_file=self.missing_kill_file(),
            require_ownership=False,
        )
        self.assertFalse(officer.require_ownership)
        self.assertTrue(officer.verify_ownership())
        self.assertEqual(officer.stats.requests_made, 0)

    def test_default_still_requires_a_token(self) -> None:
        scope = make_scope(8765)
        scope["authorization"] = {}
        with self.assertRaises(SafetyStop):
            SafetyOfficer(scope, kill_file=self.missing_kill_file())
        officer = SafetyOfficer(make_scope(8765), kill_file=self.missing_kill_file())
        self.assertTrue(officer.require_ownership)

    def test_skip_ownership_keeps_host_and_budget(self) -> None:
        with token_server() as port:
            scope = make_scope(port, max_requests=1)
            officer = SafetyOfficer(
                scope,
                kill_file=self.missing_kill_file(),
                require_ownership=False,
            )
            url = scope["target"]["verify_url"]
            with self.assertRaises(SafetyStop):
                officer.before_request("http://evil.example.com/")
            officer.before_request(url)
            self.assertEqual(officer.remaining_requests, 0)
            with self.assertRaises(SafetyStop):
                officer.before_request(url)

    def test_skip_ownership_keeps_kill_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kill = Path(tmp) / "KILL"
            kill.write_text("stop", encoding="utf-8")
            scope = make_scope(8765)
            officer = SafetyOfficer(
                scope, kill_file=kill, require_ownership=False
            )
            with self.assertRaises(SafetyStop):
                officer.verify_ownership()


class ScopeTests(unittest.TestCase):
    def test_demo_scope_is_valid(self) -> None:
        scope = load_scope(ROOT / "scope.demo.json")
        self.assertIn("target", scope)

    def test_missing_section_is_rejected(self) -> None:
        with self.assertRaises(SafetyStop):
            validate_scope({"target": {}, "authorization": {}})

    def test_endpoint_host_must_be_allowed(self) -> None:
        scope = make_scope(8765, allowed_hosts=["example.com"])
        with self.assertRaises(SafetyStop):
            validate_scope(scope)

    def test_bad_json_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "scope.bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(SafetyStop):
                load_scope(bad)

    def test_empty_allowed_hosts_is_rejected(self) -> None:
        scope = make_scope(8765, allowed_hosts=[])
        with self.assertRaises(SafetyStop):
            validate_scope(scope)


if __name__ == "__main__":
    unittest.main()
