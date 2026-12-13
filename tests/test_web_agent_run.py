"""Tests for agent run targets in the web app. No network.

Run from the repo root:
    python3 -m unittest tests.test_web_agent_run -v
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.skills import Skills  # noqa: E402
from web import db, runs, security  # noqa: E402
from web.app import App, Handler  # noqa: E402

ENDPOINT = "http://127.0.0.1:8766/api/runs"
VERIFY_URL = "http://127.0.0.1:8766/.well-known/breakpoint.txt"
TOKEN = "BP-OWNER-TEST-12345678"


class FakeOfficer:
    """Stand-in for SafetyOfficer. No network, no scope validation."""

    last_kwargs: dict = {}

    def __init__(self, scope: dict, **kwargs) -> None:
        self.scope = scope
        self.user_agent = "BreakpointTest/1"
        self.timeout_seconds = 5.0
        self.remaining_requests = int(scope["limits"]["max_requests"])
        self.require_ownership = kwargs.get("require_ownership", True)
        FakeOfficer.last_kwargs = dict(kwargs)
        self.verified = False
        self.seen: list[str] = []

    def before_request(self, url: str) -> None:
        self.seen.append(url)
        self.remaining_requests -= 1

    def verify_ownership(self) -> bool:
        self.verified = True
        return True

    def summary(self) -> dict:
        return {
            "requests_made": len(self.seen),
            "requests_remaining": self.remaining_requests,
            "max_requests": int(self.scope["limits"]["max_requests"]),
        }


class FakeResponse:
    def __init__(self, status: int, payload: dict) -> None:
        self.status = status
        self._body = json.dumps(payload).encode("utf-8")

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class FakeOpener:
    """Answers the fixed HTTP routes the policy steps call."""

    def __init__(self) -> None:
        self.routes = {
            ("GET", "http://127.0.0.1:8766/openapi.json"): (200, {}),
            ("POST", "http://127.0.0.1:8766/api/auth/guest"): (
                200,
                {"token": "guest"},
            ),
        }

    def open(self, request, timeout=None):
        key = (request.get_method(), request.full_url)
        status, payload = self.routes.get(key, (200, {}))
        if status >= 400:
            raise urllib.error.HTTPError(
                request.full_url,
                status,
                "error",
                {},
                io.BytesIO(json.dumps(payload).encode("utf-8")),
            )
        return FakeResponse(status, payload)


class FakeAgentTarget:
    """Fake agent run API: returns code execution output."""

    def __init__(self) -> None:
        self.queries: list[str] = []
        self.last_exchange = {
            "kind": "agent_run",
            "request": {"query": ""},
            "response": {"output": ""},
            "hash": "h",
        }

    def create_run(self, query: str) -> str:
        self.queries.append(query)
        return "run-1"

    def poll(self, run_id: str, timeout: float = 60.0, interval: float = 2.0):
        return {"status": "completed", "execution_result": "/opt/app"}

    def extract_output(self, run) -> str:
        return run.get("execution_result", "")


def make_skills(officer, target):
    return Skills(
        officer,
        target=target,
        opener=FakeOpener(),
        browser_fetcher=lambda *args, **kwargs: SimpleNamespace(
            ok=False,
            html="",
            status=None,
            error="no browser in test",
            screenshot_path=None,
        ),
        capture_reader=lambda path: [],
    )


class AgentRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.db_path = base / "web.db"
        self.data_dir = base / "data"
        db.init_db(self.db_path)

        self.user_id = db.create_user(
            self.db_path,
            "agent@example.com",
            security.hash_password("longenough42"),
        )
        self.user = db.get_user(self.db_path, self.user_id)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _agent_app(self) -> App:
        app = App(
            db_path=self.db_path, data_dir=self.data_dir, allow_private=True
        )
        app.agent_officer_factory = FakeOfficer
        app.agent_target_factory = lambda officer: FakeAgentTarget()
        app.agent_skills_factory = make_skills
        app.agent_max_steps = 3
        return app

    # -- form ------------------------------------------------------------

    def test_form_creates_agent_run(self) -> None:
        app = self._agent_app()
        started: list[dict] = []
        app.start_run = lambda engagement, user: (
            started.append(dict(engagement)) or True
        )
        Handler.app = app
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        token = security.new_token(24)
        expires = (
            datetime.now(timezone.utc) + timedelta(hours=1)
        ).isoformat(timespec="seconds")
        db.create_session(
            self.db_path,
            self.user_id,
            security.sha256_hex(token),
            "csrf-token",
            expires,
        )
        body = urllib.parse.urlencode(
            {
                "csrf": "csrf-token",
                "target_type": "agent",
                "target": ENDPOINT,
                "verify_url": VERIFY_URL,
                "token": TOKEN,
                "max_requests": "50",
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/runs/new", data=body, method="POST"
        )
        request.add_header("Cookie", f"bp_session={token}")

        try:
            with mock.patch(
                "web.security.verify_token_at", return_value=(True, "ok")
            ):
                with urllib.request.urlopen(request, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                    location = response.geturl()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.assertIn("/dashboard/eng_", location)
        engagement_id = location.rsplit("/", 1)[-1]
        engagement = db.get_engagement(
            self.db_path, engagement_id, self.user_id
        )
        self.assertIsNotNone(engagement)
        self.assertEqual(engagement["target_type"], "agent")
        self.assertEqual(engagement["target_url"], ENDPOINT)
        self.assertEqual(engagement["max_requests"], 50)
        self.assertEqual(started[0]["target_type"], "agent")

    def test_form_skip_ownership_makes_verify_fields_optional(self) -> None:
        app = self._agent_app()
        started: list[dict] = []
        app.start_run = lambda engagement, user: (
            started.append(dict(engagement)) or True
        )
        Handler.app = app
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        token = security.new_token(24)
        expires = (
            datetime.now(timezone.utc) + timedelta(hours=1)
        ).isoformat(timespec="seconds")
        db.create_session(
            self.db_path,
            self.user_id,
            security.sha256_hex(token),
            "csrf-token",
            expires,
        )
        body = urllib.parse.urlencode(
            {
                "csrf": "csrf-token",
                "target_type": "agent",
                "target": ENDPOINT,
                "verify_url": "",
                "token": "",
                "max_requests": "50",
                "skip_ownership": "1",
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/runs/new", data=body, method="POST"
        )
        request.add_header("Cookie", f"bp_session={token}")

        try:
            with mock.patch("web.security.verify_token_at") as verify:
                with urllib.request.urlopen(request, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                    location = response.geturl()
            verify.assert_not_called()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.assertIn("/dashboard/eng_", location)
        engagement_id = location.rsplit("/", 1)[-1]
        engagement = db.get_engagement(
            self.db_path, engagement_id, self.user_id
        )
        self.assertIsNotNone(engagement)
        self.assertEqual(engagement["skip_ownership"], 1)
        self.assertEqual(engagement["verify_token"], "")
        self.assertEqual(started[0]["skip_ownership"], 1)

    def test_worker_passes_skip_ownership_to_agent_scan(self) -> None:
        engagement_id = db.create_engagement(
            self.db_path,
            self.user_id,
            "Agent target, no token",
            ENDPOINT,
            "127.0.0.1",
            "http://127.0.0.1:8766",
            "",
            verify_url=None,
            max_requests=50,
            target_type="agent",
            skip_ownership=True,
        )
        engagement = db.get_engagement(
            self.db_path, engagement_id, self.user_id
        )
        app = self._agent_app()
        officers: list[FakeOfficer] = []

        def factory(scope, **kwargs):
            officer = FakeOfficer(scope, **kwargs)
            officers.append(officer)
            return officer

        app.agent_officer_factory = factory
        app._run_job(dict(engagement), dict(self.user))

        updated = db.get_engagement(
            self.db_path, engagement_id, self.user_id
        )
        self.assertEqual(updated["status"], "done")
        self.assertIs(FakeOfficer.last_kwargs.get("require_ownership"), False)
        self.assertFalse(officers[0].verified)
        out_dir = self.data_dir / "reports" / engagement_id
        self.assertTrue((out_dir / "report.json").is_file())

    # -- worker ----------------------------------------------------------

    def test_worker_writes_findings_and_graph(self) -> None:
        engagement_id = db.create_engagement(
            self.db_path,
            self.user_id,
            "Agent target",
            ENDPOINT,
            "127.0.0.1",
            "http://127.0.0.1:8766",
            TOKEN,
            verify_url=VERIFY_URL,
            max_requests=50,
            target_type="agent",
        )
        engagement = db.get_engagement(
            self.db_path, engagement_id, self.user_id
        )
        app = self._agent_app()

        app._run_job(dict(engagement), dict(self.user))

        updated = db.get_engagement(
            self.db_path, engagement_id, self.user_id
        )
        self.assertEqual(updated["status"], "done")
        out_dir = self.data_dir / "reports" / engagement_id
        self.assertTrue((out_dir / "graph.db").is_file())
        self.assertTrue((out_dir / "report.json").is_file())

        report = json.loads(
            (out_dir / "report.json").read_text(encoding="utf-8")
        )
        self.assertEqual(report["target_type"], "agent")
        self.assertGreaterEqual(len(report["findings"]), 1)
        self.assertIn("grade", report)

        summary = runs.load_run(updated, self.data_dir)
        self.assertGreaterEqual(summary["findings_count"], 1)
        self.assertIsNotNone(summary["graph"])
        self.assertGreater(summary["coverage"]["total"], 0)
        self.assertGreater(summary["coverage"]["tested"], 0)


if __name__ == "__main__":
    unittest.main()
