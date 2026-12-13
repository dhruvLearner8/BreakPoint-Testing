"""Recording HTTP layer for Breakpoint.

Two tools live here:

* :class:`RecordingClient` wraps ``urllib`` and appends one JSON object per
  request/response pair to a JSONL file.
* :class:`RecordingProxy` is a small forwarding HTTP proxy built on
  :mod:`http.server`. Every forwarded request is recorded the same way.

The record format is deliberately close to :mod:`swarm.evidence`:

* ``request`` and ``response`` are the text bodies.
* ``request_sha256`` and ``response_sha256`` hash those exact strings with
  SHA-256, the same scheme ``swarm.evidence`` uses, so a record can be turned
  into an evidence block with :func:`to_evidence`.
* ``captured_at`` is an ISO-8601 UTC timestamp.

Bodies that are not valid UTF-8 are stored base64 encoded, with the matching
``*_encoding`` field set to ``"base64"``.

HTTPS is out of scope for the proxy for now. A plain HTTP proxy cannot see
inside TLS without a man-in-the-middle certificate authority, so HTTPS clients
would need to trust a generated CA. Until that exists the proxy records plain
HTTP only and answers ``CONNECT`` with HTTP 501. Use :class:`RecordingClient`
for HTTPS, since it records the request and response directly.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .http import build_opener

USER_AGENT = "Breakpoint-Recorder/0.1"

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


def _sha256(text: str) -> str:
    """Same hashing scheme as ``swarm.evidence``."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _body_text(data: bytes | None) -> tuple[str, str]:
    """Return ``(text, encoding)`` for a body.

    UTF-8 when possible, base64 otherwise. The text is what gets hashed, so
    the hash always matches what a reader sees in the JSONL file.
    """
    if not data:
        return "", "utf-8"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return base64.b64encode(data).decode("ascii"), "base64"


def _header_pairs(headers: Any) -> Iterable[tuple[str, str]]:
    if headers is None:
        return ()
    if hasattr(headers, "items"):
        return headers.items()
    return headers


def _headers_dict(headers: Any) -> dict[str, str]:
    """Flatten headers to a JSON-friendly dict with lower-case names."""
    out: dict[str, str] = {}
    for name, value in _header_pairs(headers):
        key = str(name).lower()
        text = str(value)
        if key in out:
            out[key] = f"{out[key]}, {text}"
        else:
            out[key] = text
    return out


def _has_header(headers: Mapping[str, str], name: str) -> bool:
    return any(key.lower() == name.lower() for key in headers)


def _encode_body(
    body: Any, headers: dict[str, str]
) -> bytes | None:
    """Turn the caller's body into bytes, JSON-encoding dicts and lists."""
    if body is None:
        return None
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    if not _has_header(headers, "content-type"):
        headers["Content-Type"] = "application/json"
    return json.dumps(body).encode("utf-8")


def make_record(
    *,
    method: str,
    url: str,
    status: int,
    request_headers: Any,
    response_headers: Any,
    request_body: bytes | None,
    response_body: bytes | None,
    source: str,
) -> dict[str, Any]:
    """Build one JSONL record. Shared by the client and the proxy."""
    req_text, req_encoding = _body_text(request_body)
    res_text, res_encoding = _body_text(response_body)
    return {
        "method": method.upper(),
        "url": url,
        "status": status,
        "request_headers": _headers_dict(request_headers),
        "response_headers": _headers_dict(response_headers),
        "request": req_text,
        "response": res_text,
        "request_encoding": req_encoding,
        "response_encoding": res_encoding,
        "request_sha256": _sha256(req_text),
        "response_sha256": _sha256(res_text),
        "request_size": len(request_body or b""),
        "response_size": len(response_body or b""),
        "captured_at": _now(),
        "source": source,
    }


def to_evidence(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return a record shaped like an ``swarm.evidence`` entry.

    The hashes are already the evidence hashes, so the result can be written
    next to evidence files or compared against them.
    """
    return {
        "method": record["method"],
        "url": record["url"],
        "status": record["status"],
        "request": record["request"],
        "response": record["response"],
        "request_sha256": record["request_sha256"],
        "response_sha256": record["response_sha256"],
        "captured_at": record["captured_at"],
        "replay": {
            "method": record["method"],
            "url": record["url"],
            "headers": dict(record.get("request_headers") or {}),
            "body": record["request"],
        },
    }


class Recorder:
    """Append-only JSONL writer. Safe to share between threads."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, record: Mapping[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")


def read_records(path: str | Path) -> list[dict[str, Any]]:
    """Read a JSONL recording file back into a list of dicts."""
    records: list[dict[str, Any]] = []
    path = Path(path)
    if not path.is_file():
        return records
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


class RecordedResponse:
    """What :class:`RecordingClient` returns. The record is also on disk."""

    def __init__(
        self,
        *,
        method: str,
        url: str,
        status: int,
        headers: dict[str, str],
        body: bytes,
        record: dict[str, Any],
    ) -> None:
        self.method = method
        self.url = url
        self.status = status
        self.headers = headers
        self.body = body
        self.record = record

    @property
    def text(self) -> str:
        return self.record["response"]

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def json(self) -> Any:
        return json.loads(self.text)


class RecordingClient:
    """``urllib`` client that writes every exchange to a JSONL file.

    HTTP error statuses (4xx/5xx) are returned as normal responses and are
    recorded. Network failures still raise ``urllib.error.URLError``.
    """

    def __init__(
        self,
        jsonl_path: str | Path,
        *,
        timeout: float = 30.0,
        user_agent: str = USER_AGENT,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.recorder = Recorder(jsonl_path)
        self.path = self.recorder.path
        self.timeout = timeout
        self.user_agent = user_agent
        self.opener = opener or build_opener()

    def get(self, url: str, **kwargs: Any) -> RecordedResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> RecordedResponse:
        return self.request("POST", url, **kwargs)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: Any = None,
        timeout: float | None = None,
    ) -> RecordedResponse:
        send_headers = dict(headers or {})
        if not _has_header(send_headers, "user-agent"):
            send_headers["User-Agent"] = self.user_agent
        payload = _encode_body(body, send_headers)

        request = urllib.request.Request(
            url,
            data=payload,
            headers=send_headers,
            method=method.upper(),
        )

        try:
            with self.opener.open(
                request, timeout=self.timeout if timeout is None else timeout
            ) as response:
                status = response.status
                response_headers = _headers_dict(response.headers)
                response_body = response.read()
                final_url = response.geturl()
        except urllib.error.HTTPError as exc:
            try:
                status = exc.code
                response_headers = _headers_dict(exc.headers)
                response_body = exc.read()
                final_url = exc.geturl() or url
            finally:
                exc.close()

        # Include the Host header the transport will add, for readable records.
        request_headers = _headers_dict(request.header_items())
        if "host" not in request_headers:
            request_headers["host"] = urlsplit(final_url).netloc

        record = make_record(
            method=method,
            url=final_url,
            status=status,
            request_headers=request_headers,
            response_headers=response_headers,
            request_body=payload,
            response_body=response_body,
            source="client",
        )
        self.recorder.write(record)
        return RecordedResponse(
            method=record["method"],
            url=record["url"],
            status=status,
            headers=response_headers,
            body=response_body,
            record=record,
        )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep 3xx responses so the proxy records the real status and Location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "BreakpointProxy/0.1"

    # Supplied by RecordingProxy on the server object.
    server: Any

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle()

    def do_CONNECT(self) -> None:  # noqa: N802
        message = (
            "HTTPS CONNECT is not supported by this recording proxy. "
            "Recording HTTPS needs a MITM certificate authority, which is out "
            "of scope for now. Use RecordingClient for HTTPS targets.\n"
        ).encode("utf-8")
        self._send(501, {"content-type": "text/plain; charset=utf-8"}, message)

    # -- request forwarding -------------------------------------------------

    def _handle(self) -> None:
        try:
            request_body = self._read_body()
        except (ValueError, OSError):
            self._send(400, {"content-type": "text/plain"}, b"Bad request body")
            return

        target = self._target_url()
        if target is None:
            self._send(
                400, {"content-type": "text/plain"}, b"Missing Host header"
            )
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
                response_headers = _headers_dict(response.headers)
                response_body = response.read()
        except urllib.error.HTTPError as exc:
            try:
                status = exc.code
                response_headers = _headers_dict(exc.headers)
                response_body = exc.read()
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            payload = f"Proxy could not reach {target}: {exc.reason}\n".encode(
                "utf-8"
            )
            self._send(
                502, {"content-type": "text/plain; charset=utf-8"}, payload
            )
            return

        record = make_record(
            method=self.command,
            url=target,
            status=status,
            request_headers=self.headers,
            response_headers=response_headers,
            request_body=request_body,
            response_body=response_body,
            source="proxy",
        )
        self.server.recorder.write(record)

        self._send(status, response_headers, response_body)

    def _target_url(self) -> str | None:
        if self.path.startswith(("http://", "https://")):
            return self.path
        host = self.headers.get("Host")
        if not host:
            return None
        return f"http://{host}{self.path}"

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
                # Consume optional trailers up to the blank line.
                while True:
                    trailer = self.rfile.readline()
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            chunks.append(self.rfile.read(size))
            self.rfile.read(2)  # trailing CRLF
        return b"".join(chunks)

    # -- response writing ---------------------------------------------------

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


class RecordingProxy:
    """Forwarding HTTP proxy that records every exchange.

    Usage::

        with RecordingProxy("proxy.jsonl") as proxy:
            # point an HTTP client at proxy.url
            ...

    Only plain HTTP is recorded. ``CONNECT`` (HTTPS) returns 501 until a MITM
    CA is added.
    """

    def __init__(
        self,
        jsonl_path: str | Path,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        forward_timeout: float = 30.0,
    ) -> None:
        self.recorder = Recorder(jsonl_path)
        self.path = self.recorder.path
        self.server = ThreadingHTTPServer((host, port), _ProxyHandler)
        self.server.daemon_threads = True
        self.server.recorder = self.recorder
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

    def start(self) -> "RecordingProxy":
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

    def __enter__(self) -> "RecordingProxy":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
