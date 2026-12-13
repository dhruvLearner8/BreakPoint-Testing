"""Tests for the public landing page.

Run from the repo root:
    python3 -m unittest tests.test_web_landing -v
"""

from __future__ import annotations

import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web.app import App, Handler  # noqa: E402


class LandingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.db_path = self.base / "web.db"
        self.data_dir = self.base / "data"

        self.app = App(
            db_path=self.db_path,
            data_dir=self.data_dir,
            allow_private=True,
        )
        Handler.app = self.app
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def _get(self, path: str) -> tuple[int, str, str]:
        request = urllib.request.Request(self.base_url + path)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return (
                    response.status,
                    response.geturl(),
                    response.read().decode("utf-8"),
                )
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8")
            exc.close()
            return exc.code, exc.geturl(), body

    def test_root_renders_without_auth(self) -> None:
        status, url, page = self._get("/")
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/"))
        self.assertIn("Find out what an attacker can do", page)
        # No login or signup redirect for the public page.
        self.assertNotIn("action=\"/login\"", page)

    def test_landing_has_required_sections(self) -> None:
        _, _, page = self._get("/")

        # What it is.
        self.assertIn("What it is", page)
        self.assertIn("done-for-you security test", page)

        # How it works in three steps.
        self.assertIn("How it works", page)
        self.assertIn("Three steps, one report", page)
        self.assertIn("Add and verify your target", page)
        self.assertIn("We attack and prove it", page)
        self.assertIn("Get the report and retest", page)

        # Who it is for.
        self.assertIn("Who it is for", page)
        self.assertIn("Startups, agencies", page)

        # A sample finding.
        self.assertIn("Sample finding", page)
        self.assertIn("Cross-client data leak", page)
        self.assertIn("What we sent", page)
        self.assertIn("What came back", page)
        self.assertIn("Fix:", page)

    def test_landing_pricing_is_marked_beta(self) -> None:
        _, _, page = self._get("/")

        self.assertIn("Pricing", page)
        self.assertIn("Beta", page)
        self.assertIn("Free quick check", page)
        self.assertIn("$0", page)
        self.assertIn("One-time test", page)
        self.assertIn("$3k", page)
        self.assertIn("$7.5k", page)
        self.assertIn("Ongoing", page)
        self.assertIn("$500", page)
        self.assertIn("$1.5k", page)

    def test_landing_links_to_signup_and_login(self) -> None:
        _, _, page = self._get("/")
        self.assertIn('href="/signup"', page)
        self.assertIn('href="/login"', page)

    def test_dashboard_stays_behind_auth(self) -> None:
        status, url, page = self._get("/dashboard")
        self.assertEqual(status, 200)
        self.assertTrue(url.endswith("/login"))
        self.assertIn("Log in", page)


if __name__ == "__main__":
    unittest.main()
