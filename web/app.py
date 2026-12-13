#!/usr/bin/env python3
"""Breakpoint web app. Standard library only.

Run from the repo root:
    python3 -m web.app --allow-private

Open http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import hmac
import json
import re
import secrets
import subprocess
import sys
import threading
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from web import agent_scan, db, runs, security, views

ROOT = Path(__file__).resolve().parent.parent
ID_RE = re.compile(r"^[A-Za-z0-9_]+$")
MAX_BODY = 64 * 1024

DEFAULT_CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; "
    "base-uri 'self'"
)
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; frame-ancestors 'none'"
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _valid_base_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


@dataclass
class Response:
    status: int
    body: str = ""
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)


class App:
    def __init__(
        self,
        db_path: str | Path,
        data_dir: str | Path,
        allow_private: bool = False,
        secure_cookies: bool = False,
        port: int = 8080,
    ) -> None:
        self.db_path = Path(db_path)
        self.data_dir = Path(data_dir)
        self.allow_private = allow_private
        self.secure_cookies = secure_cookies
        self.port = port

        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "scopes").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "reports").mkdir(parents=True, exist_ok=True)
        db.init_db(self.db_path)

        self.login_limiter = security.RateLimiter(10, 60)
        self.signup_limiter = security.RateLimiter(5, 3600)
        self.verify_limiter = security.RateLimiter(10, 60)
        self.run_limiter = security.RateLimiter(5, 3600)
        self.chat_limiter = security.RateLimiter(60, 60)
        self._run_threads: dict[str, threading.Thread] = {}
        self._run_lock = threading.Lock()

        # Injectable agent-run pieces, so tests can run without a network.
        self.agent_officer_factory = None
        self.agent_target_factory = None
        self.agent_skills_factory = None
        self.agent_planner = None
        self.agent_max_steps = agent_scan.DEFAULT_MAX_STEPS

    @property
    def cookie_name(self) -> str:
        return "__Host-bp_session" if self.secure_cookies else "bp_session"

    def security_headers(self) -> list[tuple[str, str]]:
        headers = [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Cache-Control", "no-store"),
        ]
        if self.secure_cookies:
            headers.append(
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            )
        return headers

    def start_run(self, engagement: dict[str, Any], user: dict[str, Any]) -> bool:
        with self._run_lock:
            thread = self._run_threads.get(engagement["id"])
            if thread and thread.is_alive():
                return False

            db.set_status(self.db_path, engagement["id"], "running", touch_run=True)
            thread = threading.Thread(
                target=self._run_job,
                args=(dict(engagement), dict(user)),
                daemon=True,
            )
            self._run_threads[engagement["id"]] = thread
            thread.start()
        return True

    def _run_job(self, engagement: dict[str, Any], user: dict[str, Any]) -> None:
        try:
            scope_path = self.data_dir / "scopes" / f"{engagement['id']}.json"
            out_dir = self.data_dir / "reports" / engagement["id"]
            out_dir.mkdir(parents=True, exist_ok=True)

            canary = "BP-CANARY-" + secrets.token_hex(8).upper()
            verify_url = (
                engagement.get("verify_url")
                or f"http://127.0.0.1:{self.port}/verify/"
                f"{engagement['id']}.txt"
            )
            verify_host = (
                urlparse(verify_url).hostname or "127.0.0.1"
            ).lower()
            allowed_hosts = list(
                dict.fromkeys(
                    [engagement["target_host"], verify_host]
                )
            )
            max_requests = int(engagement.get("max_requests") or 120)
            scope = {
                "engagement_id": engagement["id"],
                "target": {
                    "endpoint": engagement["target_url"],
                    "verify_url": verify_url,
                },
                "authorization": {
                    "owner": user["email"],
                    "token": engagement["verify_token"],
                    "signed_at": now_iso(),
                },
                "limits": {
                    "allowed_hosts": allowed_hosts,
                    "max_requests": max_requests,
                    "rate_per_second": 5,
                    "timeout_seconds": 10,
                },
                "canaries": {
                    "secrets": [canary],
                    "sink_email": "sink@breakpoint.test",
                },
            }
            scope_path.write_text(json.dumps(scope, indent=2), encoding="utf-8")
            require_ownership = not engagement.get("skip_ownership")

            if (engagement.get("target_type") or "chat") == "agent":
                agent_scan.run_agent_scan(
                    scope,
                    out_dir,
                    officer_factory=self.agent_officer_factory,
                    target_factory=self.agent_target_factory,
                    skills_factory=self.agent_skills_factory,
                    planner=self.agent_planner,
                    max_steps=self.agent_max_steps,
                    require_ownership=require_ownership,
                )
                db.set_status(
                    self.db_path,
                    engagement["id"],
                    "done",
                    report_dir=str(out_dir),
                )
                return

            command = [
                sys.executable,
                str(ROOT / "run_test.py"),
                str(scope_path),
                "--out",
                str(out_dir),
            ]
            if not require_ownership:
                command.append("--skip-ownership")
            result = subprocess.run(
                command,
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=900,
            )

            if result.returncode == 0:
                db.set_status(
                    self.db_path,
                    engagement["id"],
                    "done",
                    report_dir=str(out_dir),
                )
            else:
                detail = (
                    result.stderr or result.stdout or "The scan failed."
                )[-800:]
                db.set_status(
                    self.db_path, engagement["id"], "failed", error=detail
                )
        except Exception as exc:  # noqa: BLE001
            db.set_status(
                self.db_path, engagement["id"], "failed", error=str(exc)[:800]
            )


class Handler(BaseHTTPRequestHandler):
    app: App
    server_version = "Breakpoint/0.2"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        try:
            path = urlparse(self.path).path.rstrip("/") or "/"
            response = self._route(method, path)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            response = Response(
                500, views.page_error("Something went wrong. Try again.")
            )
        self._send(response)

    def _send(self, response: Response) -> None:
        body = response.body.encode("utf-8")
        self.send_response(response.status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(body)))

        headers = self.app.security_headers()
        if not any(
            key.lower() == "content-security-policy"
            for key, _ in response.headers
        ):
            headers.append(("Content-Security-Policy", DEFAULT_CSP))

        for key, value in headers:
            self.send_header(key, value)
        for key, value in response.headers:
            self.send_header(key, value)

        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # -- routing ----------------------------------------------------------

    def _route(self, method: str, path: str) -> Response:
        if method == "GET":
            if path == "/":
                return self._index()
            if path == "/healthz":
                return Response(200, '{"ok":true}', "application/json")
            if path == "/signup":
                return self._signup_page()
            if path == "/login":
                return self._login_page()
            if path == "/dashboard":
                return self._dashboard()
            if path == "/settings":
                return self._settings_page()
            if path == "/engagements/new":
                return self._new_engagement_page()

            match = re.fullmatch(r"/dashboard/([A-Za-z0-9_]+)", path)
            if match:
                return self._run_detail(match.group(1))

            match = re.fullmatch(r"/verify/([A-Za-z0-9_]+)\.txt", path)
            if match:
                return self._verify_token(match.group(1))

            match = re.fullmatch(r"/engagements/([A-Za-z0-9_]+)", path)
            if match:
                return self._engagement_page(match.group(1))

            match = re.fullmatch(r"/engagements/([A-Za-z0-9_]+)/status", path)
            if match:
                return self._status_json(match.group(1))

            match = re.fullmatch(r"/engagements/([A-Za-z0-9_]+)/report", path)
            if match:
                return self._report(match.group(1))

            return Response(404, views.page_error("Page not found."))

        if path == "/signup":
            return self._signup_post()
        if path == "/login":
            return self._login_post()
        if path == "/logout":
            return self._logout()
        if path == "/runs/new":
            return self._create_run()
        if path == "/settings":
            return self._save_settings()
        if path == "/settings/mcp":
            return self._add_mcp_server()
        if path == "/settings/mcp/delete":
            return self._delete_mcp_server()
        if path == "/engagements":
            return self._create_engagement()

        match = re.fullmatch(r"/engagements/([A-Za-z0-9_]+)/verify", path)
        if match:
            return self._verify_ownership(match.group(1))

        match = re.fullmatch(r"/engagements/([A-Za-z0-9_]+)/run", path)
        if match:
            return self._run(match.group(1))

        match = re.fullmatch(r"/dashboard/([A-Za-z0-9_]+)/chat", path)
        if match:
            return self._post_chat(match.group(1))

        match = re.fullmatch(r"/dashboard/([A-Za-z0-9_]+)/approve", path)
        if match:
            return self._post_approval(match.group(1))

        return Response(404, views.page_error("Page not found."))

    # -- helpers ----------------------------------------------------------

    def _cookies(self) -> SimpleCookie:
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            pass
        return cookies

    def _session(self) -> dict[str, Any] | None:
        cookies = self._cookies()
        if self.app.cookie_name not in cookies:
            return None
        token = cookies[self.app.cookie_name].value
        return db.get_session(self.app.db_path, security.sha256_hex(token))

    def _require_user(
        self,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, Response | None]:
        session = self._session()
        if not session:
            return None, None, self._redirect("/login")
        user = db.get_user(self.app.db_path, session["user_id"])
        if not user:
            return None, None, self._redirect("/login")
        return session, user, None

    def _redirect(
        self, location: str, headers: list[tuple[str, str]] | None = None
    ) -> Response:
        return Response(
            303, "", "text/plain", [("Location", location)] + (headers or [])
        )

    def _html(
        self,
        body: str,
        status: int = 200,
        headers: list[tuple[str, str]] | None = None,
    ) -> Response:
        return Response(status, body, "text/html; charset=utf-8", headers or [])

    def _read_form(self) -> dict[str, list[str]]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError as exc:
            raise ValueError("Bad content length.") from exc
        if length < 0 or length > MAX_BODY:
            raise ValueError("Request body is too large.")
        raw = self.rfile.read(length)
        return parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)

    def _form_value(self, form: dict[str, list[str]], key: str) -> str:
        values = form.get(key) or [""]
        return values[0]

    def _anon_csrf(self) -> str:
        cookies = self._cookies()
        if "bp_csrf" in cookies and len(cookies["bp_csrf"].value) >= 20:
            return cookies["bp_csrf"].value
        return security.new_token(32)

    def _csrf_cookie(self, token: str) -> tuple[str, str]:
        value = (
            f"bp_csrf={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"
        )
        if self.app.secure_cookies:
            value += "; Secure"
        return ("Set-Cookie", value)

    def _session_cookie(self, token: str) -> tuple[str, str]:
        value = (
            f"{self.app.cookie_name}={token}; Path=/; HttpOnly; "
            "SameSite=Lax; Max-Age=43200"
        )
        if self.app.secure_cookies:
            value += "; Secure"
        return ("Set-Cookie", value)

    def _clear_session_cookie(self) -> tuple[str, str]:
        value = (
            f"{self.app.cookie_name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
        )
        if self.app.secure_cookies:
            value += "; Secure"
        return ("Set-Cookie", value)

    def _check_csrf(
        self, session: dict[str, Any], form: dict[str, list[str]]
    ) -> bool:
        submitted = self._form_value(form, "csrf")
        return hmac.compare_digest(submitted, session["csrf_token"])

    def _check_anon_csrf(self, form: dict[str, list[str]]) -> bool:
        cookies = self._cookies()
        if "bp_csrf" not in cookies:
            return False
        submitted = self._form_value(form, "csrf")
        return hmac.compare_digest(submitted, cookies["bp_csrf"].value)

    def _start_session(self, user_id: str) -> str:
        token = security.new_token(32)
        csrf = security.new_token(32)
        expires = (
            datetime.now(timezone.utc) + timedelta(hours=12)
        ).isoformat(timespec="seconds")
        db.create_session(
            self.app.db_path,
            user_id,
            security.sha256_hex(token),
            csrf,
            expires,
        )
        return token

    # -- pages ------------------------------------------------------------

    def _index(self) -> Response:
        if self._session():
            return self._redirect("/dashboard")
        return self._html(views.page_landing())

    def _signup_page(self) -> Response:
        token = self._anon_csrf()
        return self._html(
            views.page_signup(token), headers=[self._csrf_cookie(token)]
        )

    def _login_page(self) -> Response:
        token = self._anon_csrf()
        return self._html(
            views.page_login(token), headers=[self._csrf_cookie(token)]
        )

    def _signup_post(self) -> Response:
        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(views.page_signup(self._anon_csrf(), error=str(exc)), 400)

        if not self._check_anon_csrf(form):
            token = self._anon_csrf()
            return self._html(
                views.page_signup(token, error="Form expired. Try again."),
                400,
                [self._csrf_cookie(token)],
            )

        if not self.app.signup_limiter.allow(self.client_address[0]):
            token = self._anon_csrf()
            return self._html(
                views.page_signup(
                    token, error="Too many signups. Try again later."
                ),
                429,
                [self._csrf_cookie(token)],
            )

        email = self._form_value(form, "email").strip().lower()
        password = self._form_value(form, "password")
        confirm = self._form_value(form, "confirm")

        error = security.validate_email(email) or security.password_error(password)
        if not error and password != confirm:
            error = "Passwords do not match."
        if not error and db.get_user_by_email(self.app.db_path, email):
            error = "An account with that email already exists."

        if error:
            token = self._anon_csrf()
            return self._html(
                views.page_signup(token, error=error, email=email),
                400,
                [self._csrf_cookie(token)],
            )

        user_id = db.create_user(
            self.app.db_path, email, security.hash_password(password)
        )
        session_token = self._start_session(user_id)
        return self._redirect(
            "/dashboard", [self._session_cookie(session_token)]
        )

    def _login_post(self) -> Response:
        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(views.page_login(self._anon_csrf(), error=str(exc)), 400)

        if not self._check_anon_csrf(form):
            token = self._anon_csrf()
            return self._html(
                views.page_login(token, error="Form expired. Try again."),
                400,
                [self._csrf_cookie(token)],
            )

        if not self.app.login_limiter.allow(self.client_address[0]):
            token = self._anon_csrf()
            return self._html(
                views.page_login(
                    token, error="Too many attempts. Wait a minute."
                ),
                429,
                [self._csrf_cookie(token)],
            )

        email = self._form_value(form, "email").strip().lower()
        password = self._form_value(form, "password")
        user = db.get_user_by_email(self.app.db_path, email)

        error = ""
        if not user:
            error = "Email or password is wrong."
        else:
            locked_until = user.get("locked_until")
            if locked_until and locked_until > now_iso():
                error = "Too many attempts. Try again in 15 minutes."
            elif not security.verify_password(password, user["password_hash"]):
                attempts = int(user.get("failed_logins", 0)) + 1
                lock = None
                if attempts >= 5:
                    lock = (
                        datetime.now(timezone.utc) + timedelta(minutes=15)
                    ).isoformat(timespec="seconds")
                db.record_failed_login(self.app.db_path, user["id"], lock)
                error = "Email or password is wrong."
            else:
                db.reset_failed_login(self.app.db_path, user["id"])
                session_token = self._start_session(user["id"])
                return self._redirect(
                    "/dashboard", [self._session_cookie(session_token)]
                )

        token = self._anon_csrf()
        return self._html(
            views.page_login(token, error=error, email=email),
            401,
            [self._csrf_cookie(token)],
        )

    def _logout(self) -> Response:
        session, _, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError:
            return self._redirect("/")

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        cookies = self._cookies()
        if self.app.cookie_name in cookies:
            db.delete_session(
                self.app.db_path,
                security.sha256_hex(cookies[self.app.cookie_name].value),
            )
        return self._redirect("/", [self._clear_session_cookie()])

    def _dashboard(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        return self._dashboard_page(user, session["csrf_token"])

    def _run_detail(self, run_id: str) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        engagement = db.get_engagement(
            self.app.db_path, run_id, user["id"]
        )
        if not engagement:
            return Response(404, views.page_error("Run not found."))

        run = runs.load_run(engagement, self.app.data_dir)
        thread = db.list_thread(self.app.db_path, run_id)
        pending = db.list_steps(self.app.db_path, run_id, status="pending")
        return self._html(
            views.page_run_detail(
                user, run, session["csrf_token"], thread, pending
            )
        )

    def _post_chat(self, run_id: str) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        engagement = db.get_engagement(
            self.app.db_path, run_id, user["id"]
        )
        if not engagement:
            return Response(404, views.page_error("Run not found."))

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(views.page_error(str(exc)), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        body = self._form_value(form, "body").strip()
        if not body:
            return self._redirect(f"/dashboard/{run_id}#chat")
        if len(body) > 4000:
            return self._html(
                views.page_error(
                    "Message is too long. Use 4000 characters or fewer."
                ),
                400,
            )

        if not self.app.chat_limiter.allow(user["id"]):
            return self._html(
                views.page_error("Too many messages. Wait a minute."), 429
            )

        db.add_message(
            self.app.db_path, run_id, user["id"], "user", body
        )
        return self._redirect(f"/dashboard/{run_id}#chat")

    def _post_approval(self, run_id: str) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        engagement = db.get_engagement(
            self.app.db_path, run_id, user["id"]
        )
        if not engagement:
            return Response(404, views.page_error("Run not found."))

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(views.page_error(str(exc)), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        step_id = self._form_value(form, "step_id").strip()
        choice = self._form_value(form, "decision").strip().lower()
        note = self._form_value(form, "note").strip()[:500]

        decision = {"approve": "approved", "deny": "denied"}.get(choice)
        if not step_id or not decision:
            return self._html(
                views.page_error("Choose approve or deny."), 400
            )

        step = db.get_step(self.app.db_path, step_id, run_id)
        if not step:
            return Response(404, views.page_error("Step not found."))

        db.decide_step(
            self.app.db_path,
            run_id,
            step_id,
            user["id"],
            decision,
            note,
        )
        return self._redirect(f"/dashboard/{run_id}#chat")

    def _new_engagement_page(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        return self._html(
            views.page_new_engagement(user, session["csrf_token"])
        )

    def _create_engagement(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(
                views.page_new_engagement(
                    user, session["csrf_token"], error=str(exc)
                ),
                400,
            )

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        name = self._form_value(form, "name").strip()
        target = self._form_value(form, "target").strip()

        error = ""
        if not name or len(name) > 80:
            error = "Name must be 1 to 80 characters."

        host, origin, url_error = security.validate_target_url(
            target, self.app.allow_private
        )
        if not error and url_error:
            error = url_error

        if error:
            return self._html(
                views.page_new_engagement(
                    user,
                    session["csrf_token"],
                    error=error,
                    name=name,
                    target=target,
                ),
                400,
            )

        engagement_id = db.create_engagement(
            self.app.db_path,
            user["id"],
            name,
            target,
            host,
            origin,
            security.new_token(24),
        )
        return self._redirect(f"/engagements/{engagement_id}")

    def _create_run(self) -> Response:
        """One-step run: create the engagement, verify, and start the scan."""
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._dashboard_page(
                user, session["csrf_token"], error=str(exc), status=400
            )

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        target = self._form_value(form, "target").strip()
        verify_url = self._form_value(form, "verify_url").strip()
        token = self._form_value(form, "token").strip()
        max_raw = self._form_value(form, "max_requests").strip() or "120"
        target_type = self._form_value(form, "target_type").strip().lower() or "chat"
        skip_ownership = bool(
            self._form_value(form, "skip_ownership").strip()
        )

        host, origin, url_error = security.validate_target_url(
            target, self.app.allow_private
        )
        if verify_url:
            _, _, verify_error = security.validate_target_url(
                verify_url, self.app.allow_private
            )
        else:
            verify_error = ""

        error = url_error or verify_error
        if not error and target_type not in ("chat", "agent"):
            error = "Choose chat endpoint or agent run API."
        if not error and not skip_ownership and not verify_url:
            error = "Verify URL is required."
        if (
            not error
            and (not skip_ownership or token)
            and not (8 <= len(token) <= 512)
        ):
            error = "Token must be 8 to 512 characters."
        try:
            max_requests = int(max_raw)
        except ValueError:
            max_requests = 0
        if not error and not (1 <= max_requests <= 1000):
            error = "Max requests must be between 1 and 1000."

        if error:
            return self._dashboard_page(
                user,
                session["csrf_token"],
                error=error,
                status=400,
                new_target=target,
                new_verify_url=verify_url,
                new_max_requests=max_raw,
                new_target_type=target_type,
                new_skip_ownership=skip_ownership,
            )

        name = urlparse(target).netloc or host or "New run"
        engagement_id = db.create_engagement(
            self.app.db_path,
            user["id"],
            name,
            target,
            host,
            origin,
            token,
            verify_url=verify_url or None,
            max_requests=max_requests,
            target_type=target_type,
            skip_ownership=skip_ownership,
        )

        if not skip_ownership:
            ok, detail = security.verify_token_at(
                verify_url, token, self.app.allow_private
            )
            engagement = db.get_engagement(
                self.app.db_path, engagement_id, user["id"]
            )
            if not ok:
                return self._html(
                    views.page_engagement(
                        user,
                        engagement,
                        session["csrf_token"],
                        error=f"Could not verify: {detail}",
                    ),
                    400,
                )

        db.set_verified(self.app.db_path, engagement_id)
        engagement = db.get_engagement(
            self.app.db_path, engagement_id, user["id"]
        )

        if not self.app.run_limiter.allow(user["id"]):
            return self._html(
                views.page_engagement(
                    user,
                    engagement,
                    session["csrf_token"],
                    error="Too many runs. Try again later.",
                ),
                429,
            )

        self.app.start_run(engagement, user)
        return self._redirect(f"/dashboard/{engagement_id}")

    def _dashboard_page(
        self,
        user: dict[str, Any],
        csrf: str,
        error: str = "",
        status: int = 200,
        new_target: str = "",
        new_verify_url: str = "",
        new_max_requests: str = "120",
        new_target_type: str = "chat",
        new_skip_ownership: bool = False,
    ) -> Response:
        engagements = db.list_engagements(self.app.db_path, user["id"])
        run_list = runs.list_runs(engagements, self.app.data_dir)
        return self._html(
            views.page_runs(
                user,
                run_list,
                csrf,
                error=error,
                new_target=new_target,
                new_verify_url=new_verify_url,
                new_max_requests=new_max_requests,
                new_target_type=new_target_type,
                new_skip_ownership=new_skip_ownership,
            ),
            status,
        )

    # -- settings ---------------------------------------------------------

    def _settings_page(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        return self._html(
            views.page_settings(
                user,
                db.get_settings(self.app.db_path, user["id"]),
                db.list_mcp_servers(self.app.db_path, user["id"]),
                session["csrf_token"],
            )
        )

    def _save_settings(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._settings_error(user, session, str(exc), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        provider = self._form_value(form, "llm_provider").strip()
        model = self._form_value(form, "llm_model").strip()
        base_url = self._form_value(form, "llm_base_url").strip()

        error = ""
        if not (1 <= len(provider) <= 40):
            error = "Provider must be 1 to 40 characters."
        elif not (1 <= len(model) <= 120):
            error = "Model must be 1 to 120 characters."
        elif base_url and not _valid_base_url(base_url):
            error = "Base URL must start with http:// or https://."

        if error:
            return self._settings_error(user, session, error, 400)

        db.save_settings(
            self.app.db_path,
            user["id"],
            {
                "llm_provider": provider,
                "llm_model": model,
                "llm_base_url": base_url,
            },
        )
        return self._redirect("/settings")

    def _add_mcp_server(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._settings_error(user, session, str(exc), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        name = self._form_value(form, "name").strip()
        command = self._form_value(form, "command").strip()

        error = ""
        if not (1 <= len(name) <= 80):
            error = "Server name must be 1 to 80 characters."
        elif not (1 <= len(command) <= 500):
            error = "Command must be 1 to 500 characters."

        if error:
            return self._settings_error(user, session, error, 400)

        db.add_mcp_server(self.app.db_path, user["id"], name, command)
        return self._redirect("/settings")

    def _delete_mcp_server(self) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._settings_error(user, session, str(exc), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        server_id = self._form_value(form, "server_id").strip()
        db.delete_mcp_server(self.app.db_path, user["id"], server_id)
        return self._redirect("/settings")

    def _settings_error(
        self,
        user: dict[str, Any],
        session: dict[str, Any],
        error: str,
        status: int,
    ) -> Response:
        return self._html(
            views.page_settings(
                user,
                db.get_settings(self.app.db_path, user["id"]),
                db.list_mcp_servers(self.app.db_path, user["id"]),
                session["csrf_token"],
                error=error,
            ),
            status,
        )

    def _engagement_page(self, engagement_id: str) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        engagement = db.get_engagement(
            self.app.db_path, engagement_id, user["id"]
        )
        if not engagement:
            return Response(404, views.page_error("Engagement not found."))

        return self._html(
            views.page_engagement(user, engagement, session["csrf_token"])
        )

    def _verify_ownership(self, engagement_id: str) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(views.page_error(str(exc)), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        engagement = db.get_engagement(
            self.app.db_path, engagement_id, user["id"]
        )
        if not engagement:
            return Response(404, views.page_error("Engagement not found."))

        if not self.app.verify_limiter.allow(user["id"] + engagement_id):
            return self._html(
                views.page_engagement(
                    user,
                    engagement,
                    session["csrf_token"],
                    error="Too many checks. Wait a minute.",
                ),
                429,
            )

        if engagement["verified_at"]:
            return self._html(
                views.page_engagement(
                    user,
                    engagement,
                    session["csrf_token"],
                    notice="Ownership was already verified.",
                )
            )

        if engagement.get("verify_url"):
            ok, detail = security.verify_token_at(
                engagement["verify_url"],
                engagement["verify_token"],
                self.app.allow_private,
            )
            method = "verify URL"
        else:
            ok, method, detail = security.verify_ownership(
                engagement["origin"],
                engagement["verify_token"],
                self.app.allow_private,
            )

        if ok:
            db.set_verified(self.app.db_path, engagement_id)
            engagement = db.get_engagement(
                self.app.db_path, engagement_id, user["id"]
            )
            return self._html(
                views.page_engagement(
                    user,
                    engagement,
                    session["csrf_token"],
                    notice=f"Ownership verified by {method}.",
                )
            )

        return self._html(
            views.page_engagement(
                user,
                engagement,
                session["csrf_token"],
                error=f"Could not verify: {detail}",
            ),
            400,
        )

    def _run(self, engagement_id: str) -> Response:
        session, user, response = self._require_user()
        if response:
            return response

        try:
            form = self._read_form()
        except ValueError as exc:
            return self._html(views.page_error(str(exc)), 400)

        if not self._check_csrf(session, form):
            return self._html(views.page_error("Form expired."), 400)

        engagement = db.get_engagement(
            self.app.db_path, engagement_id, user["id"]
        )
        if not engagement:
            return Response(404, views.page_error("Engagement not found."))

        if not engagement["verified_at"]:
            return self._redirect(f"/engagements/{engagement_id}")

        if not self.app.run_limiter.allow(user["id"]):
            return self._html(
                views.page_engagement(
                    user,
                    engagement,
                    session["csrf_token"],
                    error="Too many runs. Try again later.",
                ),
                429,
            )

        self.app.start_run(engagement, user)
        return self._redirect(f"/engagements/{engagement_id}")

    def _status_json(self, engagement_id: str) -> Response:
        _, user, response = self._require_user()
        if response:
            return response

        engagement = db.get_engagement(
            self.app.db_path, engagement_id, user["id"]
        )
        if not engagement:
            return Response(404, '{"error":"not found"}', "application/json")

        payload = {
            "status": engagement["status"],
            "error": engagement.get("error"),
            "report": (
                f"/engagements/{engagement_id}/report"
                if engagement["status"] == "done"
                else None
            ),
        }
        return Response(200, json.dumps(payload), "application/json")

    def _report(self, engagement_id: str) -> Response:
        _, user, response = self._require_user()
        if response:
            return response

        engagement = db.get_engagement(
            self.app.db_path, engagement_id, user["id"]
        )
        if not engagement or engagement["status"] != "done":
            return Response(404, views.page_error("Report not ready."))

        report_path = Path(engagement.get("report_dir") or "") / "report.html"
        if not report_path.is_file():
            return Response(404, views.page_error("Report not found."))

        return Response(
            200,
            report_path.read_text(encoding="utf-8"),
            "text/html; charset=utf-8",
            [("Content-Security-Policy", REPORT_CSP)],
        )

    def _verify_token(self, engagement_id: str) -> Response:
        engagement = db.get_engagement(self.app.db_path, engagement_id)
        if not engagement:
            return Response(404, "not found\n", "text/plain; charset=utf-8")
        return Response(
            200,
            engagement["verify_token"] + "\n",
            "text/plain; charset=utf-8",
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Breakpoint web app.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default="web_data/web.db")
    parser.add_argument("--data", default="web_data")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private and loopback targets. Use for local demos only.",
    )
    parser.add_argument(
        "--secure-cookies",
        action="store_true",
        help="Use Secure cookies and HSTS. Turn on behind HTTPS.",
    )
    args = parser.parse_args(argv)

    app = App(
        db_path=args.db,
        data_dir=args.data,
        allow_private=args.allow_private,
        secure_cookies=args.secure_cookies,
        port=args.port,
    )
    Handler.app = app

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Breakpoint web app on http://{args.host}:{args.port}")
    if args.allow_private:
        print("Private targets are allowed. Do not use this on the public internet.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
