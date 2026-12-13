"""Tests for the run chat thread and approval actions.

Run from the repo root:
    python3 -m unittest tests.test_web_chat -v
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
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web import db, security  # noqa: E402
from web.app import App, Handler  # noqa: E402

TARGET = "http://127.0.0.1:6553/chat"


class WebChatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.db_path = base / "web.db"
        self.data_dir = base / "data"
        db.init_db(self.db_path)

        self.user_id = db.create_user(
            self.db_path,
            "chat@example.com",
            security.hash_password("longenough42"),
        )
        self.engagement_id = db.create_engagement(
            self.db_path,
            self.user_id,
            "Chat target",
            TARGET,
            "127.0.0.1",
            "http://127.0.0.1:6553",
            "token-chat",
        )
        db.set_status(
            self.db_path,
            self.engagement_id,
            "done",
            report_dir=str(self.data_dir / "reports" / self.engagement_id),
        )

        self.csrf = "csrf-chat"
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

        self.app = App(
            db_path=self.db_path,
            data_dir=self.data_dir,
            allow_private=True,
        )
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
        self.tmp.cleanup()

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
            with urllib.request.urlopen(request, timeout=5) as response:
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

    def test_message_posts_and_renders(self) -> None:
        status, url, page = self._request(
            f"/dashboard/{self.engagement_id}/chat",
            {
                "csrf": self.csrf,
                "body": "Please focus on the export tool.",
            },
        )

        self.assertEqual(status, 200)
        self.assertIn(f"/dashboard/{self.engagement_id}", url)
        self.assertIn("Conversation", page)
        self.assertIn("Please focus on the export tool.", page)

        messages = db.list_messages(self.db_path, self.engagement_id)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["body"], "Please focus on the export tool.")
        self.assertEqual(messages[0]["user_id"], self.user_id)
        self.assertEqual(messages[0]["role"], "user")

    def test_approval_is_recorded_and_shown(self) -> None:
        step_id = db.create_step(
            self.db_path,
            self.engagement_id,
            "Email the client report",
            "Sends the report to the client inbox.",
        )

        status, url, page = self._request(
            f"/dashboard/{self.engagement_id}/approve",
            {
                "csrf": self.csrf,
                "step_id": step_id,
                "decision": "approve",
                "note": "Looks safe.",
            },
        )

        self.assertEqual(status, 200)
        self.assertIn(f"/dashboard/{self.engagement_id}", url)

        step = db.get_step(self.db_path, step_id, self.engagement_id)
        self.assertIsNotNone(step)
        self.assertEqual(step["status"], "approved")
        self.assertEqual(step["decided_by"], self.user_id)
        self.assertTrue(step["decided_at"])
        self.assertEqual(step["note"], "Looks safe.")

        self.assertIn("Approved", page)
        self.assertIn("Email the client report", page)
        self.assertIn("Looks safe.", page)
        self.assertIn("chat@example.com", page)

        thread = db.list_thread(self.db_path, self.engagement_id)
        self.assertEqual(len(thread), 1)
        self.assertEqual(thread[0]["kind"], "approval")
        self.assertEqual(thread[0]["decision"], "approved")
        self.assertEqual(thread[0]["approver_email"], "chat@example.com")

        # A decided step is no longer pending.
        pending = db.list_steps(
            self.db_path, self.engagement_id, status="pending"
        )
        self.assertEqual(pending, [])

    def test_deny_is_recorded(self) -> None:
        step_id = db.create_step(
            self.db_path, self.engagement_id, "Delete the test data"
        )
        status, _, page = self._request(
            f"/dashboard/{self.engagement_id}/approve",
            {
                "csrf": self.csrf,
                "step_id": step_id,
                "decision": "deny",
                "note": "Too risky.",
            },
        )

        self.assertEqual(status, 200)
        step = db.get_step(self.db_path, step_id, self.engagement_id)
        self.assertEqual(step["status"], "denied")
        self.assertEqual(step["note"], "Too risky.")
        self.assertIn("Denied", page)
        self.assertIn("Too risky.", page)

    def test_unauthenticated_access_redirects(self) -> None:
        status, url, page = self._request(
            f"/dashboard/{self.engagement_id}", cookie=False
        )
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/login"))
        self.assertIn("Log in", page)

        status, url, page = self._request(
            f"/dashboard/{self.engagement_id}/chat",
            {"csrf": "whatever", "body": "hello"},
            cookie=False,
        )
        self.assertTrue(url.endswith("/login"))
        self.assertIn("Log in", page)

    def test_post_without_csrf_is_rejected(self) -> None:
        status, _, page = self._request(
            f"/dashboard/{self.engagement_id}/chat",
            {"body": "No token here."},
        )
        self.assertEqual(status, 400)
        self.assertIn("Form expired", page)
        self.assertEqual(
            db.list_messages(self.db_path, self.engagement_id), []
        )


if __name__ == "__main__":
    unittest.main()
