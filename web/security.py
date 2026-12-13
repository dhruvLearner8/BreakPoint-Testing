"""Security helpers for the web app.

Passwords use PBKDF2-HMAC-SHA256. Sessions are random tokens stored hashed.
Forms use CSRF tokens. Verification fetches are limited and checked for SSRF.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from swarm.http import build_opener

PBKDF2_ITERATIONS = 600_000
MAX_FETCH_BYTES = 256 * 1024
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations),
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def password_error(password: str) -> str:
    if len(password) < 12:
        return "Use at least 12 characters."
    if len(password) > 128:
        return "Use at most 128 characters."
    if not re.search(r"[A-Za-z]", password):
        return "Add at least one letter."
    if not re.search(r"\d", password):
        return "Add at least one number."
    return ""


def validate_email(email: str) -> str:
    email = email.strip().lower()
    if len(email) > 254:
        return "Email is too long."
    if not EMAIL_RE.match(email):
        return "Enter a valid email address."
    return ""


class RateLimiter:
    """Simple in-memory sliding window. Good enough for one server."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [hit for hit in self._hits.get(key, []) if now - hit < self.window]
            if len(hits) >= self.limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True


def _ip_is_allowed(ip: ipaddress._BaseAddress, allow_private: bool) -> bool:
    if ip.is_global:
        return True
    if allow_private and (ip.is_private or ip.is_loopback):
        return True
    return False


def is_public_host(host: str, allow_private: bool) -> bool:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False

    if not infos:
        return False

    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False
        if not _ip_is_allowed(ip, allow_private):
            return False
    return True


def validate_target_url(
    url: str, allow_private: bool
) -> tuple[str | None, str | None, str]:
    """Return (host, origin, error). Error is empty on success."""
    if not isinstance(url, str):
        return None, None, "Enter a URL."

    url = url.strip()
    if len(url) > 2048:
        return None, None, "URL is too long."

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return None, None, "Use http or https."
    if not parsed.hostname:
        return None, None, "URL needs a host."
    if parsed.username or parsed.password:
        return None, None, "Remove the username and password from the URL."

    try:
        port = parsed.port
    except ValueError:
        return None, None, "Port is not valid."
    if port is not None and not (1 <= port <= 65535):
        return None, None, "Port is not valid."

    host = parsed.hostname.lower()
    if len(host) > 253:
        return None, None, "Host name is too long."
    if not is_public_host(host, allow_private):
        return (
            None,
            None,
            "Host resolves to a private or reserved address. "
            "Use a public host or start the server with --allow-private.",
        )

    origin = f"{parsed.scheme}://{parsed.netloc}"
    return host, origin, ""


def is_safe_url(url: str, allow_private: bool) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return is_public_host(parsed.hostname, allow_private)


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def __init__(self, allow_private: bool) -> None:
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_safe_url(newurl, self.allow_private):
            raise urllib.error.HTTPError(
                newurl, code, "Unsafe redirect", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_text(
    url: str, allow_private: bool, timeout: float = 8.0
) -> tuple[str, str]:
    if not is_safe_url(url, allow_private):
        raise ValueError("URL is not allowed.")

    opener = build_opener(_SafeRedirect(allow_private))
    request = urllib.request.Request(
        url, headers={"User-Agent": "BreakpointVerifier/0.1"}
    )

    try:
        with opener.open(request, timeout=timeout) as response:
            content_type = response.headers.get("Content-Type", "")
            raw = response.read(MAX_FETCH_BYTES + 1)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise ValueError(f"HTTP {code}") from exc
    except urllib.error.URLError as exc:
        raise ValueError(f"Could not reach the target: {exc.reason}") from exc

    if len(raw) > MAX_FETCH_BYTES:
        raise ValueError("Response is too large.")
    return raw.decode("utf-8", "replace"), content_type


def _meta_tokens(html_text: str) -> list[str]:
    tokens = []
    for tag in re.findall(r"<meta\b[^>]*>", html_text, re.IGNORECASE):
        name = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.IGNORECASE)
        content = re.search(r'content\s*=\s*["\']([^"\']*)["\']', tag, re.IGNORECASE)
        if (
            name
            and content
            and name.group(1).lower() == "breakpoint-verification"
        ):
            tokens.append(content.group(1))
    return tokens


def verify_token_at(
    url: str, token: str, allow_private: bool
) -> tuple[bool, str]:
    """Check that a single verify URL serves the exact token."""
    try:
        text, _ = fetch_text(url, allow_private)
    except ValueError as exc:
        return False, str(exc)

    if hmac.compare_digest(text.strip(), token.strip()):
        return True, f"Token found at {url}."
    return False, f"The verify URL did not serve the expected token: {url}"


def verify_ownership(
    origin: str, token: str, allow_private: bool
) -> tuple[bool, str, str]:
    """Try the well-known file, then a meta tag on the homepage."""
    errors: list[str] = []

    try:
        text, _ = fetch_text(origin + "/.well-known/breakpoint.txt", allow_private)
        if hmac.compare_digest(text.strip(), token):
            return True, "file", "Token found at /.well-known/breakpoint.txt."
        errors.append("file: token did not match")
    except ValueError as exc:
        errors.append(f"file: {exc}")

    try:
        text, _ = fetch_text(origin + "/", allow_private)
        if token in _meta_tokens(text):
            return True, "meta", "Meta tag found on the homepage."
        errors.append("meta: tag not found")
    except ValueError as exc:
        errors.append(f"meta: {exc}")

    return False, "", "; ".join(errors)
