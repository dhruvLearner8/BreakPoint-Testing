"""Egress allowlist and a small HTTP(S) proxy for Breakpoint sandboxes.

Two pieces live here:

* :class:`EgressPolicy` decides whether a URL or host is allowed. An entry in
  the allowlist is either an exact host (``api.example.com``) or a domain
  suffix written as ``.example.com`` or ``*.example.com``. A suffix entry
  matches the base domain and every subdomain. A plain entry matches only
  that exact host.
* :class:`EgressProxy` is a standard-library forwarding proxy. Plain HTTP is
  forwarded after the host is checked. HTTPS is tunnelled with ``CONNECT``
  after the target host is checked. A blocked request gets HTTP 403. Every
  decision is written to a JSONL log.

Limitations (read this before relying on it for isolation)
---------------------------------------------------------
The proxy is only a boundary for clients that send their traffic through it,
for example because ``HTTP_PROXY`` / ``HTTPS_PROXY`` are set. A command that
opens a raw socket, uses a direct IP address, speaks a non-HTTP protocol,
uses UDP, or ignores the proxy environment can bypass it. HTTPS is not
intercepted, so only the host is checked, not the path. DNS rebinding is not
handled. For hard enforcement, put the container on a network that can only
reach the proxy, or add iptables / network-namespace rules. The runner
documents the same limitation.

Standard library only.
"""

from __future__ import annotations

import json
import select
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .http import build_opener

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

# Headers a proxy should not blindly copy onto the forwarded request.
_DROP_REQUEST_HEADERS = HOP_BY_HOP | {"host", "content-length"}

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _host_from(value: str) -> str:
    """Return the lower-case hostname from a URL or bare host.

    Accepts ``https://example.com/x``, ``example.com:8443``, and
    ``example.com/path``. Returns ``""`` when no host can be found.
    """
    if not isinstance(value, str):
        raise TypeError("url must be a string.")
    text = value.strip()
    if not text:
        return ""

    if "://" in text or text.startswith("//"):
        parsed = urlsplit(text)
    else:
        parsed = urlsplit("//" + text)

    host = parsed.hostname or ""
    return host.lower().rstrip(".")


def _split_authority(authority: str, default_port: int) -> tuple[str, int]:
    """Split ``host:port`` or ``[ipv6]:port`` into ``(host, port)``."""
    text = authority.strip()
    if not text:
        raise ValueError("empty authority.")

    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"bad IPv6 authority: {authority!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":"):
            return host, int(rest[1:])
        if rest:
            raise ValueError(f"bad authority: {authority!r}")
        return host, default_port

    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if not port_text:
            return host, default_port
        return host, int(port_text)
    return text, default_port


class _DecisionLog:
    """Append-only JSONL log. Safe to share between proxy threads."""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: Mapping[str, Any]) -> None:
        if self.path is None:
            return
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")


@dataclass(frozen=True)
class EgressDecision:
    """The result of checking one URL against the allowlist."""

    url: str
    host: str
    allowed: bool
    reason: str
    rule: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "host": self.host,
            "allowed": self.allowed,
            "reason": self.reason,
            "rule": self.rule,
        }


class EgressPolicy:
    """Allow only listed hosts. Exact entries and suffix entries are supported.

    ``EgressPolicy(["api.example.com", ".example.com"])`` allows
    ``api.example.com`` exactly and ``example.com`` plus every subdomain.
    """

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        *,
        log_path: str | Path | None = None,
        name: str = "egress",
    ) -> None:
        self.name = name
        self.exact: set[str] = set()
        self.suffixes: set[str] = set()

        try:
            entries = list(allowed_hosts)
        except TypeError as exc:
            raise TypeError("allowed_hosts must be an iterable of strings.") from exc

        for raw in entries:
            if not isinstance(raw, str):
                raise TypeError("allowed_hosts must contain strings.")
            entry = raw.strip().lower().rstrip(".")
            if not entry:
                raise ValueError("allowed_hosts must not contain empty entries.")

            if entry.startswith("*."):
                suffix = _host_from(entry[2:])
                if not suffix:
                    raise ValueError(f"bad suffix entry: {raw!r}")
                self.suffixes.add(suffix)
            elif entry.startswith("."):
                suffix = _host_from(entry[1:])
                if not suffix:
                    raise ValueError(f"bad suffix entry: {raw!r}")
                self.suffixes.add(suffix)
            else:
                host = _host_from(entry)
                if not host:
                    raise ValueError(f"bad host entry: {raw!r}")
                self.exact.add(host)

        self.log = _DecisionLog(log_path)

    @classmethod
    def from_scope(
        cls, scope: Mapping[str, Any], **kwargs: Any
    ) -> "EgressPolicy":
        """Build a policy from ``scope["limits"]["allowed_hosts"]``."""
        try:
            hosts = scope["limits"]["allowed_hosts"]
        except (KeyError, TypeError) as exc:
            raise ValueError("scope is missing limits.allowed_hosts.") from exc
        return cls(hosts, **kwargs)

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        """The normalised entries, exact first then suffixes."""
        return tuple(sorted(self.exact) + sorted("." + s for s in self.suffixes))

    def _decide(self, value: str) -> EgressDecision:
        host = _host_from(value)
        if not host:
            return EgressDecision(value, "", False, "missing host", None)

        if host in self.exact:
            return EgressDecision(value, host, True, "exact host", "exact")

        for suffix in self.suffixes:
            if host == suffix or host.endswith("." + suffix):
                return EgressDecision(value, host, True, "domain suffix", "suffix")

        return EgressDecision(
            value,
            host,
            False,
            f"host '{host}' is not in the allowlist",
            None,
        )

    def allows(self, value: str) -> bool:
        """True when ``value`` (a URL or host) is allowed. Does not log."""
        return self._decide(value).allowed

    def check(
        self,
        value: str,
        *,
        method: str | None = None,
        source: str = "policy",
    ) -> EgressDecision:
        """Return the decision and append it to the JSONL log."""
        decision = self._decide(value)
        record = decision.as_dict()
        record["at"] = _now()
        record["source"] = source
        record["method"] = (method or "").upper() or None
        record["policy"] = self.name
        self.log.write(record)
        return decision


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep 3xx responses so the proxy returns the real status and Location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class _EgressHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "BreakpointEgress/0.1"

    server: Any

    def do_GET(self) -> None:  # noqa: N802
        self._handle_http()

    def do_POST(self) -> None:  # noqa: N802
        self._handle_http()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_http()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_http()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_http()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_http()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle_http()

    def do_CONNECT(self) -> None:  # noqa: N802
        self._handle_connect()

    # -- plain HTTP ---------------------------------------------------------

    def _handle_http(self) -> None:
        try:
            request_body = self._read_body()
        except (ValueError, OSError):
            self._send(400, {"content-type": "text/plain"}, b"Bad request body")
            return

        target = self._target_url()
        if target is None:
            self._send(400, {"content-type": "text/plain"}, b"Missing Host header")
            return

        decision = self.server.policy.check(
            target, method=self.command, source="proxy"
        )
        if not decision.allowed:
            self._blocked(decision)
            return

        forward_headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower() not in _DROP_REQUEST_HEADERS
        }
        request = urllib.request.Request(
            target,
            data=request_body or None,
            headers=forward_headers,
            method=self.command,
        )

        try:
            with self.server.opener.open(
                request, timeout=self.server.forward_timeout
            ) as response:
                status = response.status
                response_headers = dict(response.headers.items())
                response_body = response.read()
        except urllib.error.HTTPError as exc:
            try:
                status = exc.code
                response_headers = dict(exc.headers.items())
                response_body = exc.read()
            finally:
                exc.close()
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            payload = f"Proxy could not reach {target}: {reason}\n".encode("utf-8")
            self._send(502, {"content-type": "text/plain; charset=utf-8"}, payload)
            return

        self._send(status, response_headers, response_body)

    def _target_url(self) -> str | None:
        if self.path.startswith(("http://", "https://")):
            return self.path
        host = self.headers.get("Host")
        if not host:
            return None
        return f"http://{host}{self.path}"

    def _blocked(self, decision: EgressDecision) -> None:
        payload = (
            f"Egress blocked: {decision.reason}.\n"
            f"Allowed hosts: {', '.join(self.server.policy.allowed_hosts) or '(none)'}\n"
        ).encode("utf-8")
        self._send(403, {"content-type": "text/plain; charset=utf-8"}, payload)

    # -- HTTPS tunnel -------------------------------------------------------

    def _handle_connect(self) -> None:
        authority = self.path
        target = f"https://{authority}"
        decision = self.server.policy.check(
            target, method="CONNECT", source="proxy"
        )
        if not decision.allowed:
            self._blocked(decision)
            self.close_connection = True
            return

        try:
            host, port = _split_authority(authority, _DEFAULT_PORTS["https"])
        except ValueError:
            self._send(400, {"content-type": "text/plain"}, b"Bad CONNECT target")
            self.close_connection = True
            return

        try:
            remote = socket.create_connection(
                (host, port), timeout=self.server.forward_timeout
            )
        except OSError as exc:
            payload = f"Proxy could not reach {host}:{port}: {exc}\n".encode("utf-8")
            self._send(502, {"content-type": "text/plain; charset=utf-8"}, payload)
            self.close_connection = True
            return

        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            self._tunnel(remote)
        finally:
            try:
                remote.close()
            except OSError:
                pass
            self.close_connection = True

    def _tunnel(self, remote: socket.socket) -> None:
        client = self.connection
        sockets = [client, remote]
        idle_until = time.monotonic() + 60.0

        while True:
            try:
                readable, _, exceptional = select.select(sockets, [], sockets, 1.0)
            except (OSError, ValueError):
                return
            if exceptional:
                return
            if not readable:
                if time.monotonic() >= idle_until:
                    return
                continue

            for source in readable:
                try:
                    data = source.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                destination = remote if source is client else client
                try:
                    destination.sendall(data)
                except OSError:
                    return

    # -- request/response plumbing -----------------------------------------

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            return self._read_chunked()
        length = self.headers.get("Content-Length")
        if not length:
            return b""
        return self.rfile.read(int(length))

    def _read_chunked(self) -> bytes:
        chunks: list[bytes] = []
        while True:
            line = self.rfile.readline().strip()
            if not line:
                break
            size = int(line.split(b";", 1)[0], 16)
            if size == 0:
                while True:
                    trailer = self.rfile.readline()
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            chunks.append(self.rfile.read(size))
            self.rfile.read(2)  # trailing CRLF
        return b"".join(chunks)

    def _send(
        self, status: int, headers: Mapping[str, str], body: bytes
    ) -> None:
        self.send_response(status)
        for key, value in headers.items():
            if key.lower() in HOP_BY_HOP or key.lower() == "content-length":
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def log_message(self, fmt: str, *args: object) -> None:
        pass


class EgressProxy:
    """Forwarding HTTP proxy that enforces an :class:`EgressPolicy`.

    Usage::

        policy = EgressPolicy(["api.example.com"], log_path="egress.jsonl")
        with EgressProxy(policy) as proxy:
            # point HTTP_PROXY / HTTPS_PROXY at proxy.url
            ...

    Plain HTTP is forwarded. HTTPS uses ``CONNECT`` and is tunnelled without
    interception, so only the host is checked.
    """

    def __init__(
        self,
        policy: EgressPolicy | Iterable[str] | None = None,
        allowed_hosts: Iterable[str] | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        log_path: str | Path | None = None,
        forward_timeout: float = 30.0,
    ) -> None:
        if policy is not None and not isinstance(policy, EgressPolicy):
            # Convenience: EgressProxy(["a.test", "b.test"]).
            if allowed_hosts is None and isinstance(
                policy, (list, tuple, set, frozenset)
            ):
                allowed_hosts = policy
                policy = None
            else:
                raise TypeError("policy must be an EgressPolicy or a host list.")
        if policy is None:
            policy = EgressPolicy(
                allowed_hosts or [], log_path=log_path, name="proxy"
            )
        self.policy = policy
        self.server = ThreadingHTTPServer((host, port), _EgressHandler)
        self.server.daemon_threads = True
        self.server.policy = policy
        self.server.opener = build_opener(_NoRedirect())
        self.server.forward_timeout = forward_timeout
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return self.server.server_address[0]

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "EgressProxy":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.server.serve_forever, daemon=True
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self.server.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self.server.server_close()

    def serve_forever(self) -> None:
        self.server.serve_forever()

    def __enter__(self) -> "EgressProxy":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


__all__ = [
    "EgressDecision",
    "EgressPolicy",
    "EgressProxy",
]
