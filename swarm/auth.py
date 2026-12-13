"""Authentication for targets that need a login.

Some targets only answer after a login. The shape is small and common:

  login endpoint   POST a username and password, get a token and/or cookies
  later requests   send the token as a bearer header, or send the cookies

`Credentials` describes the login. `Authenticator` performs it and remembers
what came back, so the rest of the swarm can attach the right headers or
cookies to its requests.

Every request still goes through the `SafetyOfficer`, so the scope allow-list,
request budget, rate limit, and kill switch apply to the login too. Nothing
here talks to the network on its own.

A scope may carry a `credentials` block:

    "credentials": {
      "login_url": "https://target.example/login",
      "username": "user@example.com",
      "password": "secret",
      "format": "json",              # or "form"
      "username_field": "username",  # payload field names
      "password_field": "password",
      "token_field": "token",        # where the token lives in the reply
      "header_name": "Authorization",
      "header_scheme": "Bearer",
      "extra_fields": {"tenant": "acme"},
      "extra_headers": {"X-Client": "breakpoint"}
    }

`format` is `json` by default. Use `form` for an
`application/x-www-form-urlencoded` POST. If the login replies with cookies
instead of a token, the cookies are captured and reused.
"""

from __future__ import annotations

import http.cookiejar
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from .http import build_opener

if TYPE_CHECKING:  # pragma: no cover - import for typing only
    from .safety import SafetyOfficer

# Common places a login reply puts a bearer token.
TOKEN_KEYS = (
    "token",
    "access_token",
    "accessToken",
    "auth_token",
    "id_token",
    "jwt",
    "session_token",
)

# Alternate spellings accepted in a scope credentials block.
_LOGIN_URL_KEYS = ("login_url", "loginUrl", "url")
_USERNAME_KEYS = ("username", "user", "email")
_PASSWORD_KEYS = ("password", "pass", "secret")
_FORMAT_KEYS = ("format", "payload_format", "payloadFormat", "encoding")
_USERNAME_FIELD_KEYS = ("username_field", "usernameField", "user_field", "userField")
_PASSWORD_FIELD_KEYS = ("password_field", "passwordField", "pass_field", "passField")
_TOKEN_FIELD_KEYS = ("token_field", "tokenField")
_HEADER_NAME_KEYS = ("header_name", "headerName", "token_header", "tokenHeader")
_HEADER_SCHEME_KEYS = ("header_scheme", "headerScheme", "token_prefix", "tokenPrefix")


class AuthError(RuntimeError):
    """Login failed or the credentials block is unusable."""


def _first(mapping: Mapping[str, Any], keys: Iterable[str], default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _as_dict(value: Any, where: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise AuthError(f"{where} must be a JSON object.")
    return dict(value)


def _find_field(value: Any, names: Iterable[str], depth: int = 0) -> Any:
    """Find the first named non-empty field anywhere in a JSON document."""
    if depth > 6:
        return None
    if isinstance(value, Mapping):
        for name in names:
            if name in value and value[name] not in (None, "", [], {}):
                return value[name]
        for child in value.values():
            found = _find_field(child, names, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _find_field(child, names, depth + 1)
            if found is not None:
                return found
    return None


@dataclass
class Credentials:
    """How to log in to a target. Built from a scope `credentials` block."""

    login_url: str = ""
    username: str = ""
    password: str = ""
    method: str = "POST"
    payload_format: str = "json"
    username_field: str = "username"
    password_field: str = "password"
    token_field: str = "token"
    header_name: str = "Authorization"
    header_scheme: str = "Bearer"
    extra_fields: dict[str, Any] = field(default_factory=dict)
    extra_headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.method = str(self.method or "POST").upper()
        self.payload_format = str(self.payload_format or "json").lower()
        if self.payload_format not in ("json", "form"):
            raise AuthError(
                f"credentials.format must be 'json' or 'form', got "
                f"{self.payload_format!r}."
            )
        if self.method not in ("POST", "PUT", "PATCH"):
            raise AuthError(
                f"credentials.method must be POST, PUT or PATCH, got "
                f"{self.method!r}."
            )
        self.extra_fields = _as_dict(self.extra_fields, "credentials.extra_fields")
        self.extra_headers = {
            str(key): str(value)
            for key, value in _as_dict(
                self.extra_headers, "credentials.extra_headers"
            ).items()
        }

    @classmethod
    def from_scope(cls, scope: Mapping[str, Any]) -> "Credentials | None":
        """Build credentials from a scope, or return None if there are none."""
        block = scope.get("credentials")
        if block is None:
            return None
        if not isinstance(block, Mapping):
            raise AuthError("Scope 'credentials' must be a JSON object.")

        target = scope.get("target") if isinstance(scope.get("target"), Mapping) else {}
        login_url = _first(block, _LOGIN_URL_KEYS) or _first(target, _LOGIN_URL_KEYS)
        if not isinstance(login_url, str) or not login_url.strip():
            raise AuthError("credentials.login_url must be a non-empty string.")

        username = _first(block, _USERNAME_KEYS, "")
        password = _first(block, _PASSWORD_KEYS, "")
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthError("credentials.username and password must be strings.")
        if not username or not password:
            raise AuthError("credentials needs both username and password.")

        payload_format = _first(block, _FORMAT_KEYS, "json")
        if not isinstance(payload_format, str):
            raise AuthError("credentials.format must be a string.")

        header_scheme = _first(block, _HEADER_SCHEME_KEYS, "Bearer")
        if header_scheme is None:
            header_scheme = ""
        if not isinstance(header_scheme, str):
            raise AuthError("credentials.header_scheme must be a string.")

        return cls(
            login_url=login_url.strip(),
            username=username,
            password=password,
            method=str(_first(block, ("method",), "POST")),
            payload_format=payload_format,
            username_field=str(_first(block, _USERNAME_FIELD_KEYS, "username")),
            password_field=str(_first(block, _PASSWORD_FIELD_KEYS, "password")),
            token_field=str(_first(block, _TOKEN_FIELD_KEYS, "token")),
            header_name=str(_first(block, _HEADER_NAME_KEYS, "Authorization")),
            header_scheme=header_scheme,
            extra_fields=_as_dict(
                _first(block, ("extra_fields", "extraFields", "fields")),
                "credentials.extra_fields",
            ),
            extra_headers=_as_dict(
                _first(block, ("extra_headers", "extraHeaders")),
                "credentials.extra_headers",
            ),
        )


class Authenticator:
    """Log in once, then apply the token or cookies to later requests."""

    def __init__(
        self,
        credentials: Credentials,
        officer: "SafetyOfficer | None" = None,
        opener: Any | None = None,
        timeout: float | None = None,
    ) -> None:
        if not isinstance(credentials, Credentials):
            raise AuthError("Authenticator needs a Credentials instance.")
        self.credentials = credentials
        self.officer = officer
        self.timeout = timeout

        # The cookie jar fills from Set-Cookie on the login reply.
        self.cookiejar = http.cookiejar.CookieJar()
        self.opener = opener or build_opener(
            urllib.request.HTTPCookieProcessor(self.cookiejar)
        )

        self.token: str | None = None
        self.last_status: int = 0
        self.last_body: str = ""
        self.logged_in: bool = False

    @classmethod
    def from_scope(
        cls,
        scope: Mapping[str, Any],
        officer: "SafetyOfficer | None" = None,
        opener: Any | None = None,
        timeout: float | None = None,
    ) -> "Authenticator | None":
        """Build an authenticator from a scope, or None if there are no credentials."""
        credentials = Credentials.from_scope(scope)
        if credentials is None:
            return None
        return cls(credentials, officer=officer, opener=opener, timeout=timeout)

    # -- login ---------------------------------------------------------

    def _payload(self) -> tuple[bytes, str]:
        """Return the login body and its Content-Type."""
        data: dict[str, Any] = dict(self.credentials.extra_fields)
        data[self.credentials.username_field] = self.credentials.username
        data[self.credentials.password_field] = self.credentials.password

        if self.credentials.payload_format == "form":
            body = urllib.parse.urlencode(data).encode("utf-8")
            return body, "application/x-www-form-urlencoded"
        body = json.dumps(data).encode("utf-8")
        return body, "application/json"

    def _timeout(self) -> float:
        if self.timeout is not None:
            return float(self.timeout)
        if self.officer is not None:
            return float(self.officer.timeout_seconds)
        return 10.0

    def login(self) -> "Authenticator":
        """POST the credentials and capture a token and/or cookies."""
        if self.officer is not None:
            self.officer.before_request(self.credentials.login_url)

        body, content_type = self._payload()
        headers = {
            "Content-Type": content_type,
            "Accept": "application/json",
        }
        if self.officer is not None:
            headers["User-Agent"] = self.officer.user_agent
        headers.update(self.credentials.extra_headers)

        request = urllib.request.Request(
            self.credentials.login_url,
            data=body,
            headers=headers,
            method=self.credentials.method,
        )

        try:
            with self.opener.open(request, timeout=self._timeout()) as response:
                self.last_status = int(getattr(response, "status", 200))
                raw = response.read(65536)
        except urllib.error.HTTPError as exc:
            try:
                self.last_status = int(exc.code)
                raw = exc.read(65536)
            finally:
                exc.close()
            self.last_body = raw.decode("utf-8", "replace")
            raise AuthError(
                f"Login returned HTTP {self.last_status}: {self.last_body[:200]}"
            ) from exc
        except urllib.error.URLError as exc:
            raise AuthError(
                f"Could not reach login URL {self.credentials.login_url}: "
                f"{exc.reason}."
            ) from exc

        self.last_body = raw.decode("utf-8", "replace")
        payload: Any = {}
        if self.last_body:
            try:
                payload = json.loads(self.last_body)
            except json.JSONDecodeError:
                payload = {}

        self.token = self._extract_token(payload)
        self.logged_in = True

        if self.token is None and not self.cookie_header():
            raise AuthError(
                "Login succeeded but returned no token or cookies: "
                f"{self.last_body[:200]}"
            )
        return self

    def _extract_token(self, payload: Any) -> str | None:
        if not isinstance(payload, (Mapping, list)):
            return None
        # The configured field wins, then the common names.
        token = _find_field(payload, (self.credentials.token_field,))
        if not isinstance(token, str) or not token:
            token = _find_field(payload, TOKEN_KEYS)
        if isinstance(token, str) and token:
            return token
        return None

    def ensure_login(self) -> "Authenticator":
        """Log in only once."""
        if not self.logged_in:
            self.login()
        return self

    # -- applying auth -------------------------------------------------

    def auth_headers(self) -> dict[str, str]:
        """Headers that carry the token, if one was captured."""
        headers = dict(self.credentials.extra_headers)
        if self.token:
            scheme = self.credentials.header_scheme.strip()
            value = f"{scheme} {self.token}" if scheme else self.token
            headers[self.credentials.header_name] = value
        return headers

    def cookie_header(self) -> str:
        """The captured cookies as a single Cookie header value."""
        parts: list[str] = []
        for cookie in self.cookiejar:
            if getattr(cookie, "is_expired", lambda: False)():
                continue
            parts.append(f"{cookie.name}={cookie.value}")
        return "; ".join(parts)

    def apply(self, headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """Merge auth headers and cookies into a header mapping."""
        merged = dict(headers or {})
        merged.update(self.auth_headers())
        cookie = self.cookie_header()
        if cookie:
            merged["Cookie"] = cookie
        return merged

    def has_auth(self) -> bool:
        return bool(self.token or self.cookie_header())
