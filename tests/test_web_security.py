"""Tests for web security helpers."""

from __future__ import annotations

import sys
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web import security  # noqa: E402

TOKEN = "verify-token-1234567890"


class _VerifyHandler(BaseHTTPRequestHandler):
    token = TOKEN
    mode = "file"

    def do_GET(self) -> None:  # noqa: N802
        if self.mode == "file" and self.path == "/.well-known/breakpoint.txt":
            body = self.token
            content_type = "text/plain"
        elif self.mode == "meta" and self.path == "/":
            body = (
                "<html><head>"
                f'<meta name="breakpoint-verification" content="{self.token}">'
                "</head></html>"
            )
            content_type = "text/html"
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
def verify_server(mode: str = "file", token: str = TOKEN):
    handler = type("H", (_VerifyHandler,), {"mode": mode, "token": token})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify(self) -> None:
        stored = security.hash_password("correct horse 42")
        self.assertTrue(security.verify_password("correct horse 42", stored))
        self.assertFalse(security.verify_password("wrong horse 42", stored))

    def test_password_policy(self) -> None:
        self.assertIn("12", security.password_error("short1"))
        self.assertIn("number", security.password_error("onlylettershere"))
        self.assertIn("letter", security.password_error("123456789012"))
        self.assertEqual(security.password_error("longenough42"), "")


class EmailTests(unittest.TestCase):
    def test_valid_and_invalid(self) -> None:
        self.assertEqual(security.validate_email("A@Example.com"), "")
        self.assertIn("valid", security.validate_email("not-an-email"))
        self.assertIn("long", security.validate_email("a" * 250 + "@x.com"))


class RateLimiterTests(unittest.TestCase):
    def test_blocks_after_limit(self) -> None:
        limiter = security.RateLimiter(2, 60)
        self.assertTrue(limiter.allow("ip"))
        self.assertTrue(limiter.allow("ip"))
        self.assertFalse(limiter.allow("ip"))
        self.assertTrue(limiter.allow("other"))


class UrlTests(unittest.TestCase):
    def test_private_host_needs_flag(self) -> None:
        self.assertFalse(security.is_public_host("127.0.0.1", False))
        self.assertTrue(security.is_public_host("127.0.0.1", True))

    def test_validate_target_url(self) -> None:
        host, origin, error = security.validate_target_url(
            "http://127.0.0.1:8765/chat", allow_private=True
        )
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(origin, "http://127.0.0.1:8765")
        self.assertEqual(error, "")

        _, _, error = security.validate_target_url(
            "http://127.0.0.1:8765/chat", allow_private=False
        )
        self.assertIn("private", error)

        _, _, error = security.validate_target_url("ftp://example.com", True)
        self.assertIn("http", error)

        _, _, error = security.validate_target_url(
            "http://user:pass@example.com", True
        )
        self.assertIn("username", error)


class VerifyTests(unittest.TestCase):
    def test_file_token(self) -> None:
        with verify_server("file") as origin:
            ok, method, _ = security.verify_ownership(origin, TOKEN, True)
        self.assertTrue(ok)
        self.assertEqual(method, "file")

    def test_meta_token(self) -> None:
        with verify_server("meta") as origin:
            ok, method, _ = security.verify_ownership(origin, TOKEN, True)
        self.assertTrue(ok)
        self.assertEqual(method, "meta")

    def test_wrong_token_fails(self) -> None:
        with verify_server("file") as origin:
            ok, method, detail = security.verify_ownership(
                origin, "wrong-token", True
            )
        self.assertFalse(ok)
        self.assertEqual(method, "")
        self.assertIn("file", detail)


if __name__ == "__main__":
    unittest.main()
