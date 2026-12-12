"""Tests for unauthenticated recon."""

from __future__ import annotations

import sys
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.recon import recon  # noqa: E402

HTML = """<html><head>
<title>Demo App</title>
<meta name="description" content="A demo">
</head><body>
<a href="/login">Login</a>
<script src="/app.js"></script>
<form action="/signup" method="post">
  <input name="email" type="email">
  <input name="password" type="password">
</form>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            body, content_type = HTML, "text/html"
        elif self.path == "/robots.txt":
            body, content_type = "User-agent: *\nDisallow: /admin", "text/plain"
        elif self.path == "/openapi.json":
            body, content_type = '{"openapi": "3.0.0"}', "application/json"
        elif self.path == "/app.js":
            body, content_type = "console.log(1)", "application/javascript"
        else:
            self.send_error(404)
            return

        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


@contextmanager
def app_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class ReconTests(unittest.TestCase):
    def test_recon_finds_the_doors(self) -> None:
        with app_server() as base:
            report = recon(base + "/")

        self.assertEqual(report.status, 200)
        self.assertEqual(report.title, "Demo App")
        self.assertIn(base + "/login", report.links)
        self.assertIn(base + "/app.js", report.scripts)
        self.assertEqual(len(report.forms), 1)
        self.assertEqual(len(report.forms[0]["inputs"]), 2)
        self.assertEqual(report.meta.get("description"), "A demo")
        self.assertIn("Disallow", report.robots)
        self.assertEqual(report.api_paths.get("/openapi.json"), 200)

    def test_bad_url_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            recon("ftp://example.com")


if __name__ == "__main__":
    unittest.main()
