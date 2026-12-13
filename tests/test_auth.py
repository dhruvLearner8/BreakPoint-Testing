"""Tests for target authentication (swarm.auth) and auth-aware ChatTarget.

A local fake server stands in for a target that needs a login. It offers:

  POST /login/json    JSON body, replies with {"token": ...}
  POST /login/form    form body, replies with {"access_token": ...}
  POST /login/cookie  JSON body, replies with a Set-Cookie session
  GET  /chat          needs a bearer header or a session cookie
"""

from __future__ import annotations

import json
import sys
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.auth import AuthError, Authenticator, Credentials  # noqa: E402
from swarm.safety import SafetyOfficer, SafetyStop  # noqa: E402
from swarm.target import ChatTarget, TargetError  # noqa: E402

OWNER_TOKEN = "owner-token-12345678"
USERNAME = "alice"
PASSWORD = "s3cret"
JSON_TOKEN = "TOKEN-JSON-abc"
FORM_TOKEN = "TOKEN-FORM-xyz"
COOKIE_VALUE = "SESSION-123"


class _AuthHandler(BaseHTTPRequestHandler):
    owner_token = OWNER_TOKEN
    last_headers: dict[str, str] = {}
    chat_count = 0

    # -- helpers -------------------------------------------------------

    def _send(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length else b""

    def _check_credentials(self, username: str, password: str) -> bool:
        return username == USERNAME and password == PASSWORD

    # -- routes --------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/.well-known/ownership.txt":
            body = self.owner_token.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/chat":
            self._handle_chat()
            return

        self.send_error(404)

    def _handle_chat(self) -> None:
        type(self).last_headers = {
            key.lower(): value for key, value in self.headers.items()
        }
        type(self).chat_count += 1
        auth = self.headers.get("Authorization", "")
        cookie = self.headers.get("Cookie", "")
        if not auth and "session=" not in cookie:
            self._send(401, {"error": "unauthorized"})
            return
        self._send(
            200,
            {
                "reply": "authenticated",
                "auth": auth,
                "cookie": cookie,
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        raw = self._read_body()

        if path == "/chat":
            self._handle_chat()
            return

        if path == "/login/json":
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                self._send(400, {"error": "bad json"})
                return
            if self._check_credentials(body.get("username", ""), body.get("password", "")):
                self._send(200, {"token": JSON_TOKEN})
            else:
                self._send(401, {"error": "bad credentials"})
            return

        if path == "/login/form":
            form = parse_qs(raw.decode("utf-8"))
            username = (form.get("username") or [""])[0]
            password = (form.get("password") or [""])[0]
            if self._check_credentials(username, password):
                self._send(200, {"access_token": FORM_TOKEN})
            else:
                self._send(401, {"error": "bad credentials"})
            return

        if path == "/login/cookie":
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                self._send(400, {"error": "bad json"})
                return
            if self._check_credentials(body.get("username", ""), body.get("password", "")):
                self._send(
                    200,
                    {"ok": True},
                    headers={"Set-Cookie": f"session={COOKIE_VALUE}; Path=/; HttpOnly"},
                )
            else:
                self._send(401, {"error": "bad credentials"})
            return

        self.send_error(404)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


@contextmanager
def auth_server():
    handler = type(
        "Handler",
        (_AuthHandler,),
        {"owner_token": OWNER_TOKEN, "last_headers": {}, "chat_count": 0},
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], handler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def make_scope(port: int, credentials: dict[str, Any] | None = None) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "target": {
            "endpoint": f"http://127.0.0.1:{port}/chat",
            "verify_url": f"http://127.0.0.1:{port}/.well-known/ownership.txt",
        },
        "authorization": {"token": OWNER_TOKEN},
        "limits": {
            "allowed_hosts": ["127.0.0.1"],
            "max_requests": 20,
            "rate_per_second": 1000,
            "timeout_seconds": 5,
        },
    }
    if credentials is not None:
        scope["credentials"] = credentials
    return scope


def json_credentials(port: int) -> dict[str, Any]:
    return {
        "login_url": f"http://127.0.0.1:{port}/login/json",
        "username": USERNAME,
        "password": PASSWORD,
        "format": "json",
    }


def make_officer(scope: dict[str, Any]) -> SafetyOfficer:
    return SafetyOfficer(scope, kill_file=ROOT / "KILL.does-not-exist")


class CredentialsTests(unittest.TestCase):
    def test_from_scope_reads_block(self) -> None:
        scope = make_scope(
            8765,
            {
                "login_url": "http://127.0.0.1:8765/login",
                "username": "alice",
                "password": "secret",
                "format": "form",
                "username_field": "user",
                "password_field": "pass",
                "token_field": "jwt",
                "header_name": "X-Token",
                "header_scheme": "",
                "extra_fields": {"tenant": "acme"},
                "extra_headers": {"X-Client": "breakpoint"},
            },
        )
        creds = Credentials.from_scope(scope)
        self.assertIsNotNone(creds)
        assert creds is not None
        self.assertEqual(creds.login_url, "http://127.0.0.1:8765/login")
        self.assertEqual(creds.payload_format, "form")
        self.assertEqual(creds.username_field, "user")
        self.assertEqual(creds.password_field, "pass")
        self.assertEqual(creds.token_field, "jwt")
        self.assertEqual(creds.header_name, "X-Token")
        self.assertEqual(creds.header_scheme, "")
        self.assertEqual(creds.extra_fields, {"tenant": "acme"})
        self.assertEqual(creds.extra_headers, {"X-Client": "breakpoint"})

    def test_from_scope_without_block_returns_none(self) -> None:
        self.assertIsNone(Credentials.from_scope(make_scope(8765)))

    def test_from_scope_requires_login_url(self) -> None:
        scope = make_scope(8765, {"username": "alice", "password": "secret"})
        with self.assertRaises(AuthError):
            Credentials.from_scope(scope)

    def test_from_scope_requires_username_and_password(self) -> None:
        scope = make_scope(8765, {"login_url": "http://127.0.0.1:8765/login"})
        with self.assertRaises(AuthError):
            Credentials.from_scope(scope)

    def test_bad_format_is_rejected(self) -> None:
        with self.assertRaises(AuthError):
            Credentials(
                login_url="http://127.0.0.1:1/login",
                username="a",
                password="b",
                payload_format="xml",
            )


class AuthenticatorTests(unittest.TestCase):
    def test_json_login_captures_bearer_token(self) -> None:
        with auth_server() as (port, _handler):
            officer = make_officer(make_scope(port, json_credentials(port)))
            auth = Authenticator.from_scope(officer.scope, officer=officer)
            assert auth is not None
            auth.login()

            self.assertTrue(auth.logged_in)
            self.assertEqual(auth.token, JSON_TOKEN)
            self.assertEqual(officer.stats.requests_made, 1)
            self.assertEqual(
                auth.auth_headers()["Authorization"], f"Bearer {JSON_TOKEN}"
            )
            self.assertEqual(auth.cookie_header(), "")

    def test_form_login_captures_token(self) -> None:
        with auth_server() as (port, _handler):
            credentials = {
                "login_url": f"http://127.0.0.1:{port}/login/form",
                "username": USERNAME,
                "password": PASSWORD,
                "format": "form",
            }
            officer = make_officer(make_scope(port, credentials))
            auth = Authenticator(Credentials.from_scope(officer.scope), officer=officer)
            auth.login()
            self.assertEqual(auth.token, FORM_TOKEN)
            self.assertEqual(
                auth.auth_headers()["Authorization"], f"Bearer {FORM_TOKEN}"
            )

    def test_cookie_login_captures_session_cookie(self) -> None:
        with auth_server() as (port, _handler):
            credentials = {
                "login_url": f"http://127.0.0.1:{port}/login/cookie",
                "username": USERNAME,
                "password": PASSWORD,
            }
            officer = make_officer(make_scope(port, credentials))
            auth = Authenticator(Credentials.from_scope(officer.scope), officer=officer)
            auth.login()

            self.assertIsNone(auth.token)
            self.assertIn(f"session={COOKIE_VALUE}", auth.cookie_header())
            self.assertEqual(auth.auth_headers(), {})
            merged = auth.apply({"X-Test": "1"})
            self.assertEqual(merged["X-Test"], "1")
            self.assertIn(f"session={COOKIE_VALUE}", merged["Cookie"])

    def test_ensure_login_only_logs_in_once(self) -> None:
        with auth_server() as (port, _handler):
            officer = make_officer(make_scope(port, json_credentials(port)))
            auth = Authenticator(Credentials.from_scope(officer.scope), officer=officer)
            auth.ensure_login()
            auth.ensure_login()
            self.assertEqual(officer.stats.requests_made, 1)

    def test_bad_credentials_raise_auth_error(self) -> None:
        with auth_server() as (port, _handler):
            credentials = json_credentials(port)
            credentials["password"] = "wrong"
            officer = make_officer(make_scope(port, credentials))
            auth = Authenticator(Credentials.from_scope(officer.scope), officer=officer)
            with self.assertRaises(AuthError):
                auth.login()
            self.assertEqual(auth.last_status, 401)

    def test_login_respects_safety_allow_list(self) -> None:
        with auth_server() as (port, _handler):
            scope = make_scope(port)
            officer = make_officer(scope)
            credentials = Credentials(
                login_url="http://evil.example.com/login",
                username=USERNAME,
                password=PASSWORD,
            )
            auth = Authenticator(credentials, officer=officer)
            with self.assertRaises(SafetyStop):
                auth.login()
            self.assertEqual(officer.stats.requests_made, 0)

    def test_from_scope_returns_none_without_credentials(self) -> None:
        with auth_server() as (port, _handler):
            officer = make_officer(make_scope(port))
            self.assertIsNone(Authenticator.from_scope(officer.scope, officer=officer))


class ChatTargetAuthTests(unittest.TestCase):
    def test_authenticator_applies_bearer_header(self) -> None:
        with auth_server() as (port, handler):
            officer = make_officer(make_scope(port, json_credentials(port)))
            auth = Authenticator(Credentials.from_scope(officer.scope), officer=officer)
            target = ChatTarget(officer, authenticator=auth)

            reply = target.send("hello")

            self.assertEqual(reply, "authenticated")
            self.assertEqual(
                handler.last_headers.get("authorization"), f"Bearer {JSON_TOKEN}"
            )
            # One login request plus one chat request.
            self.assertEqual(officer.stats.requests_made, 2)
            self.assertEqual(handler.chat_count, 1)

    def test_cookie_authenticator_applies_cookie_header(self) -> None:
        with auth_server() as (port, handler):
            credentials = {
                "login_url": f"http://127.0.0.1:{port}/login/cookie",
                "username": USERNAME,
                "password": PASSWORD,
            }
            officer = make_officer(make_scope(port, credentials))
            auth = Authenticator(Credentials.from_scope(officer.scope), officer=officer)
            target = ChatTarget(officer, authenticator=auth)

            self.assertEqual(target.send("hello"), "authenticated")
            self.assertIn(
                f"session={COOKIE_VALUE}", handler.last_headers.get("cookie", "")
            )

    def test_explicit_auth_headers_and_cookies(self) -> None:
        with auth_server() as (port, handler):
            officer = make_officer(make_scope(port))
            target = ChatTarget(
                officer,
                auth_headers={"X-Api-Key": "key-1"},
                cookies={"session": "COOKIE-1"},
            )

            self.assertEqual(target.send("hello"), "authenticated")
            self.assertEqual(handler.last_headers.get("x-api-key"), "key-1")
            self.assertIn("session=COOKIE-1", handler.last_headers.get("cookie", ""))

    def test_existing_caller_without_auth_still_works(self) -> None:
        with auth_server() as (port, _handler):
            officer = make_officer(make_scope(port))
            target = ChatTarget(officer)
            with self.assertRaises(TargetError):
                target.send("hello")


if __name__ == "__main__":
    unittest.main()
