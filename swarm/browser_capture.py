"""Local receiver for the Breakpoint browser capture extension.

The extension (``extension/``) wraps ``fetch`` and ``XMLHttpRequest`` in a
page, then posts each exchange to ``http://127.0.0.1:8790/capture``. This
module is that receiver. It writes one JSON object per line to a JSONL file.

Each record is shaped like :mod:`swarm.evidence` and :mod:`swarm.proxy`:

* ``request`` and ``response`` are the text bodies that were stored.
* ``request_sha256`` and ``response_sha256`` hash those exact strings with
  SHA-256, the same scheme used elsewhere, so a capture can become evidence.
* ``record_sha256`` hashes the whole record (minus that field) with sorted
  keys. :func:`hash_record` recomputes it, so a reader can spot edits.
* ``captured_at`` is the receiver's ISO-8601 UTC timestamp.
* ``client_captured_at`` is the timestamp the extension sent, if any.

Bodies are cut to :data:`MAX_BODY_CHARS` so one huge response cannot fill the
disk. The ``*_truncated`` flags say whether a cut happened. Hashes always
cover the stored text, so they still match after truncation.

Standard library only. The server binds loopback only.

Quick use::

    from swarm.browser_capture import BrowserCapture

    with BrowserCapture("reports/browser_capture.jsonl") as capture:
        # point the extension at capture.url (default port 8790)
        ...
        for record in capture.records:
            print(record["method"], record["url"])

Or run it alone::

    python3 -m swarm.browser_capture --out reports/browser_capture.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8790
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "reports" / "browser_capture.jsonl"

# Characters kept from each body. The extension cuts at a smaller limit, so
# this is a second line of defence for anything else that posts here.
MAX_BODY_CHARS = 64 * 1024

# Largest request body accepted, in bytes.
MAX_REQUEST_BYTES = 4 * 1024 * 1024


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_record(record: dict[str, Any]) -> str:
    """Return the canonical hash of a capture record.

    The record's own ``record_sha256`` field is left out so the value can be
    recomputed after reading the file.
    """
    core = {key: value for key, value in record.items() if key != "record_sha256"}
    blob = json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _as_text(value: Any) -> str:
    """Turn any JSON value into the text that gets stored and hashed."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


def _headers(value: Any) -> dict[str, str]:
    """Flatten headers to a lower-case dict, joining duplicates."""
    out: dict[str, str] = {}
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                items.append((item[0], item[1]))
    else:
        items = []

    for name, header_value in items:
        key = str(name).lower()
        text = _as_text(header_value)
        if key in out:
            out[key] = f"{out[key]}, {text}"
        else:
            out[key] = text
    return out


def _status(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _body(value: Any, limit: int = MAX_BODY_CHARS) -> tuple[str, bool, int]:
    """Return ``(stored_text, truncated, original_size_bytes)``."""
    text = _as_text(value)
    original_size = len(text.encode("utf-8"))
    if len(text) > limit:
        return text[:limit], True, original_size
    return text, False, original_size


def make_record(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalise one posted payload into the record written to JSONL.

    Raises :class:`ValueError` when the payload has no request or page URL.
    """
    url = _as_text(payload.get("url") or payload.get("page_url"))
    page_url = _as_text(payload.get("page_url") or url)
    if not url:
        raise ValueError("payload needs a 'url' or 'page_url'")

    request_body, request_cut, request_size = _body(payload.get("request_body"))
    response_body, response_cut, response_size = _body(payload.get("response_body"))

    record: dict[str, Any] = {
        "source": "browser",
        "page_url": page_url,
        "method": (_as_text(payload.get("method")) or "GET").upper(),
        "url": url,
        "status": _status(payload.get("status")),
        "request_headers": _headers(payload.get("request_headers")),
        "response_headers": _headers(payload.get("response_headers")),
        "request": request_body,
        "response": response_body,
        "request_encoding": "utf-8",
        "response_encoding": "utf-8",
        "request_sha256": _sha256(request_body),
        "response_sha256": _sha256(response_body),
        "request_size": request_size,
        "response_size": response_size,
        "request_truncated": bool(payload.get("request_truncated")) or request_cut,
        "response_truncated": bool(payload.get("response_truncated")) or response_cut,
        "client_captured_at": payload.get("client_captured_at"),
        "captured_at": _now(),
    }
    record["record_sha256"] = hash_record(record)
    return record


def read_records(path: str | Path) -> list[dict[str, Any]]:
    """Read a capture JSONL file back into a list of dicts."""
    records: list[dict[str, Any]] = []
    path = Path(path)
    if not path.is_file():
        return records
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                # Keep good records if a write was cut off by a crash.
                continue
    return records


class _Recorder:
    """Append-only JSONL writer. Safe to share between threads."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")


class _CaptureHandler(BaseHTTPRequestHandler):
    server_version = "BreakpointBrowserCapture/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        pass

    def _cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "content-type")
        self.send_header("Access-Control-Max-Age", "86400")
        # Chrome asks for this when a public page posts to loopback directly.
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self._cors_headers()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path in ("/", "/health"):
            records = read_records(self.server.recorder.path)
            self._send_json(
                200,
                {
                    "ok": True,
                    "records": len(records),
                    "path": str(self.server.recorder.path),
                },
            )
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path != "/capture":
            self._send_json(404, {"ok": False, "error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            self._send_json(400, {"ok": False, "error": "empty body"})
            return
        if length > MAX_REQUEST_BYTES:
            self._send_json(413, {"ok": False, "error": "body too large"})
            return

        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"ok": False, "error": "invalid json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"ok": False, "error": "expected a json object"})
            return

        try:
            record = make_record(payload)
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return

        self.server.recorder.write(record)
        self._send_json(
            200,
            {
                "ok": True,
                "record_sha256": record["record_sha256"],
                "request_sha256": record["request_sha256"],
                "response_sha256": record["response_sha256"],
            },
        )


class BrowserCapture:
    """Loopback HTTP receiver that stores browser captures as JSONL.

    Usage::

        with BrowserCapture("captures.jsonl") as capture:
            # extension posts to capture.url + "/capture"
            print(capture.records)

    The server is bound in ``__init__`` and serving after :meth:`start`.
    Pass ``port=0`` to let the OS pick a free port (the test does this).
    """

    def __init__(
        self,
        jsonl_path: str | Path = DEFAULT_PATH,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
    ) -> None:
        self.recorder = _Recorder(jsonl_path)
        self.path = self.recorder.path
        self.server = ThreadingHTTPServer((host, port), _CaptureHandler)
        self.server.daemon_threads = True
        self.server.recorder = self.recorder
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

    @property
    def records(self) -> list[dict[str, Any]]:
        """Everything written to the JSONL file so far."""
        return read_records(self.path)

    def start(self) -> "BrowserCapture":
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
        """Block and serve until interrupted. Use :meth:`stop` from a thread."""
        self.server.serve_forever()

    def __enter__(self) -> "BrowserCapture":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# --- module-level convenience, one receiver at a time -----------------------

_default: BrowserCapture | None = None


def start(
    jsonl_path: str | Path = DEFAULT_PATH,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> BrowserCapture:
    """Start the default receiver and return it."""
    global _default
    stop()
    _default = BrowserCapture(jsonl_path, host=host, port=port).start()
    return _default


def stop() -> None:
    """Stop the default receiver, if one is running."""
    global _default
    if _default is not None:
        _default.stop()
        _default = None


def records() -> list[dict[str, Any]]:
    """Return the default receiver's records, or ``[]`` if it is not running."""
    return _default.records if _default is not None else []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Receive Breakpoint browser captures on loopback."
    )
    parser.add_argument("--out", default=str(DEFAULT_PATH), help="JSONL output path")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)

    capture = BrowserCapture(args.out, host=args.host, port=args.port)
    print(f"Breakpoint capture receiver on {capture.url}/capture")
    print(f"Writing to {capture.path}")
    try:
        capture.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        capture.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
