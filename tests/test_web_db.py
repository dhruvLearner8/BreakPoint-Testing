"""Tests for the web database."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web import db, security  # noqa: E402


class WebDbTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "web.db"
        db.init_db(self.path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_create_and_read_user(self) -> None:
        user_id = db.create_user(
            self.path, "a@example.com", security.hash_password("longenough42")
        )
        user = db.get_user_by_email(self.path, "a@example.com")
        self.assertIsNotNone(user)
        self.assertEqual(user["id"], user_id)
        self.assertTrue(
            security.verify_password("longenough42", user["password_hash"])
        )

    def test_session_lifecycle(self) -> None:
        user_id = db.create_user(
            self.path, "b@example.com", security.hash_password("longenough42")
        )
        token_hash = security.sha256_hex("session-token")
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(
            timespec="seconds"
        )
        db.create_session(self.path, user_id, token_hash, "csrf", expires)

        session = db.get_session(self.path, token_hash)
        self.assertIsNotNone(session)
        self.assertEqual(session["csrf_token"], "csrf")

        db.delete_session(self.path, token_hash)
        self.assertIsNone(db.get_session(self.path, token_hash))

    def test_expired_session_is_hidden(self) -> None:
        user_id = db.create_user(
            self.path, "c@example.com", security.hash_password("longenough42")
        )
        token_hash = security.sha256_hex("old-token")
        expired = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(
            timespec="seconds"
        )
        db.create_session(self.path, user_id, token_hash, "csrf", expired)
        self.assertIsNone(db.get_session(self.path, token_hash))

    def test_engagement_lifecycle(self) -> None:
        user_id = db.create_user(
            self.path, "d@example.com", security.hash_password("longenough42")
        )
        engagement_id = db.create_engagement(
            self.path,
            user_id,
            "Demo",
            "http://127.0.0.1:8765/chat",
            "127.0.0.1",
            "http://127.0.0.1:8765",
            "token-123",
        )

        engagement = db.get_engagement(self.path, engagement_id, user_id)
        self.assertEqual(engagement["status"], "pending")
        self.assertEqual(len(db.list_engagements(self.path, user_id)), 1)

        db.set_verified(self.path, engagement_id)
        engagement = db.get_engagement(self.path, engagement_id, user_id)
        self.assertEqual(engagement["status"], "verified")

        db.set_status(
            self.path, engagement_id, "done", report_dir="/tmp/report"
        )
        engagement = db.get_engagement(self.path, engagement_id, user_id)
        self.assertEqual(engagement["status"], "done")
        self.assertEqual(engagement["report_dir"], "/tmp/report")

    def test_engagement_is_scoped_to_user(self) -> None:
        user_a = db.create_user(
            self.path, "e@example.com", security.hash_password("longenough42")
        )
        user_b = db.create_user(
            self.path, "f@example.com", security.hash_password("longenough42")
        )
        engagement_id = db.create_engagement(
            self.path, user_a, "A", "http://127.0.0.1:1/chat", "127.0.0.1",
            "http://127.0.0.1:1", "token",
        )
        self.assertIsNone(
            db.get_engagement(self.path, engagement_id, user_b)
        )


if __name__ == "__main__":
    unittest.main()
