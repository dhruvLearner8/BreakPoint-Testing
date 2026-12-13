"""Tests for the dashboard new-run form and the settings page.

Run from the repo root:
    python3 -m unittest tests.test_web_settings -v
"""

from __future__ import annotations

import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web import db, security  # noqa: E402
from web.app import App, Handler  # noqa: E402

TOKEN = "verify-token-1234567890"


class _VerifyHandler(BaseHTTPRequestHandler):
    """Serves the ownership token at /verify.txt."""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/verify.txt":
            body = (TOKEN + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        pass


class WebSettingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.db_path = base / "web.db"
        self.data_dir = base / "data"
        db.init_db(self.db_path)

        self.user_id = db.create_user(
            self.db_path,
            "settings@example.com",
            security.hash_password("longenough42"),
        )

        self.csrf = "csrf-settings"
        self.session_token = security.new_token(24)
        expires = (
            datetime.now(timezone.utc) + timedelta(hours=1)
        ).isoformat(timespec="seconds")
        db.create_session(
            self.db_path,
            self.user_id,
            security.sha256_hex(self.session_token),
            self.csrf,
            expires,
        )
        self.cookie = f"bp_session={self.session_token}"

        self.verify_server = ThreadingHTTPServer(
            ("127.0.0.1", 0), _VerifyHandler
        )
        self.verify_port = self.verify_server.server_address[1]
        self.verify_thread = threading.Thread(
            target=self.verify_server.serve_forever, daemon=True
        )
        self.verify_thread.start()
        self.verify_url = (
            f"http://127.0.0.1:{self.verify_port}/verify.txt"
        )
        self.target = f"http://127.0.0.1:{self.verify_port}/chat"

        self.started: list[str] = []
        self.app = App(
            db_path=self.db_path,
            data_dir=self.data_dir,
            allow_private=True,
        )
        self.app.start_run = self._fake_start
        Handler.app = self.app

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=5)
        self.verify_server.shutdown()
        self.verify_server.server_close()
        self.verify_thread.join(timeout=5)
        self.tmp.cleanup()

    def _fake_start(self, engagement: dict, user: dict) -> bool:
        """Record the start without spawning the real scan subprocess."""
        self.started.append(engagement["id"])
        db.set_status(
            self.db_path, engagement["id"], "running", touch_run=True
        )
        return True

    def _request(
        self,
        path: str,
        data: dict | None = None,
        cookie: bool = True,
    ) -> tuple[int, str, str]:
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode("utf-8")
        request = urllib.request.Request(
            self.base + path,
            data=body,
            method="POST" if data is not None else "GET",
        )
        if cookie:
            request.add_header("Cookie", self.cookie)
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                return (
                    response.status,
                    response.geturl(),
                    response.read().decode("utf-8", "replace"),
                )
        except urllib.error.HTTPError as exc:
            try:
                return (
                    exc.code,
                    exc.geturl(),
                    exc.read().decode("utf-8", "replace"),
                )
            finally:
                exc.close()

    # -- new run form ----------------------------------------------------

    def test_dashboard_has_new_run_form(self) -> None:
        status, _, page = self._request("/dashboard")
        self.assertEqual(status, 200)
        self.assertIn('action="/runs/new"', page)
        self.assertIn('name="target"', page)
        self.assertIn('name="verify_url"', page)
        self.assertIn('name="token"', page)
        self.assertIn('name="max_requests"', page)
        self.assertIn("Create run and start scan", page)

    def test_new_run_creates_engagement_and_starts_scan(self) -> None:
        status, url, page = self._request(
            "/runs/new",
            {
                "csrf": self.csrf,
                "target": self.target,
                "verify_url": self.verify_url,
                "token": TOKEN,
                "max_requests": "150",
            },
        )

        self.assertEqual(status, 200)
        self.assertIn("/dashboard/eng_", url)

        engagements = db.list_engagements(self.db_path, self.user_id)
        self.assertEqual(len(engagements), 1)
        engagement = engagements[0]
        self.assertEqual(engagement["target_url"], self.target)
        self.assertEqual(engagement["verify_token"], TOKEN)
        self.assertEqual(engagement["verify_url"], self.verify_url)
        self.assertEqual(engagement["max_requests"], 150)
        self.assertTrue(engagement["verified_at"])
        self.assertEqual(self.started, [engagement["id"]])
        self.assertEqual(engagement["status"], "running")
        self.assertIn("Runs", page)

    def test_new_run_requires_csrf(self) -> None:
        status, _, page = self._request(
            "/runs/new",
            {
                "target": self.target,
                "verify_url": self.verify_url,
                "token": TOKEN,
                "max_requests": "120",
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("Form expired", page)
        self.assertEqual(db.list_engagements(self.db_path, self.user_id), [])
        self.assertEqual(self.started, [])

    def test_new_run_rejects_a_bad_token(self) -> None:
        status, _, page = self._request(
            "/runs/new",
            {
                "csrf": self.csrf,
                "target": self.target,
                "verify_url": self.verify_url,
                "token": "wrong-token-0000",
                "max_requests": "120",
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("Could not verify", page)
        engagements = db.list_engagements(self.db_path, self.user_id)
        self.assertEqual(len(engagements), 1)
        self.assertIsNone(engagements[0]["verified_at"])
        self.assertEqual(self.started, [])

    # -- settings --------------------------------------------------------

    def test_settings_page_shows_values_and_hides_key(self) -> None:
        db.save_settings(
            self.db_path,
            self.user_id,
            {
                "llm_provider": "deepseek",
                "llm_model": "deepseek-test-model",
                "llm_base_url": "https://example.com/v1/chat",
                "llm_api_key": "sk-super-secret-value",
            },
        )
        status, _, page = self._request("/settings")
        self.assertEqual(status, 200)
        self.assertIn("deepseek", page)
        self.assertIn("deepseek-test-model", page)
        self.assertIn("https://example.com/v1/chat", page)
        self.assertIn("never shown here", page)
        self.assertNotIn("sk-super-secret-value", page)

    def test_settings_save(self) -> None:
        status, url, page = self._request(
            "/settings",
            {
                "csrf": self.csrf,
                "llm_provider": "deepseek",
                "llm_model": "deepseek-v4.1-flash-1017-uncensored",
                "llm_base_url": "https://sableapi.com/v1/chat/completions",
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/settings"))
        self.assertIn("deepseek-v4.1-flash-1017-uncensored", page)

        saved = db.get_settings(self.db_path, self.user_id)
        self.assertEqual(saved["llm_provider"], "deepseek")
        self.assertEqual(
            saved["llm_model"], "deepseek-v4.1-flash-1017-uncensored"
        )
        self.assertEqual(
            saved["llm_base_url"], "https://sableapi.com/v1/chat/completions"
        )

    def test_settings_requires_csrf(self) -> None:
        status, _, page = self._request(
            "/settings",
            {
                "llm_provider": "deepseek",
                "llm_model": "model",
                "llm_base_url": "https://example.com",
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("Form expired", page)
        self.assertEqual(
            db.get_settings(self.db_path, self.user_id)["llm_provider"],
            db.DEFAULT_SETTINGS["llm_provider"],
        )

    def test_settings_requires_auth(self) -> None:
        status, url, page = self._request("/settings", cookie=False)
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/login"))
        self.assertIn("Log in", page)

    # -- MCP servers -----------------------------------------------------

    def test_mcp_server_add_list_and_delete(self) -> None:
        status, url, page = self._request(
            "/settings/mcp",
            {
                "csrf": self.csrf,
                "name": "files",
                "command": "npx -y server-filesystem /tmp",
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/settings"))
        self.assertIn("files", page)
        self.assertIn("npx -y server-filesystem /tmp", page)

        servers = db.list_mcp_servers(self.db_path, self.user_id)
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0]["name"], "files")
        self.assertEqual(servers[0]["command"], "npx -y server-filesystem /tmp")

        status, _, page = self._request(
            "/settings/mcp/delete",
            {"csrf": self.csrf, "server_id": servers[0]["id"]},
        )
        self.assertEqual(status, 200)
        self.assertIn("No MCP servers yet", page)
        self.assertEqual(
            db.list_mcp_servers(self.db_path, self.user_id), []
        )


if __name__ == "__main__":
    unittest.main()
