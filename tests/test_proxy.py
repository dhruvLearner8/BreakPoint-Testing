"""Tests for the recording HTTP client and proxy."""

from __future__ import annotations

import hashlib
import http.client
import json
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agents import GOALS, Finding  # noqa: E402
from swarm.evidence import capture  # noqa: E402
from swarm.proxy import (  # noqa: E402
    RecordingClient,
    RecordingProxy,
    read_records,
    to_evidence,
)


class _OriginHandler(BaseHTTPRequestHandler):
    """Small local server used as the recording target."""

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/hello"):
            body = b'{"ok": true}'
            self._send(200, "application/json", body, extra={"X-Origin": "yes"})
        elif self.path == "/missing":
            self._send(404, "text/plain", b"not here")
        elif self.path == "/redirect":
            self._send(302, "text/plain", b"", extra={"Location": "/hello"})
        else:
            self._send(404, "text/plain", b"unknown")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length)
        self._send(200, "application/octet-stream", b"echo:" + data)

    def _send(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


@contextmanager
def origin_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class RecordingClientTests(unittest.TestCase):
    def test_get_records_request_and_response(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "client.jsonl"
            client = RecordingClient(path)

            response = client.get(origin + "/hello?x=1")

            self.assertEqual(response.status, 200)
            self.assertEqual(response.text, '{"ok": true}')
            self.assertEqual(response.headers["x-origin"], "yes")
            self.assertTrue(path.is_file())

            records = read_records(path)
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record["method"], "GET")
            self.assertEqual(record["url"], origin + "/hello?x=1")
            self.assertEqual(record["status"], 200)
            self.assertEqual(record["source"], "client")
            self.assertEqual(record["request"], "")
            self.assertEqual(record["response"], '{"ok": true}')
            self.assertEqual(record["response_sha256"], _sha('{"ok": true}'))
            self.assertEqual(record["request_sha256"], _sha(""))
            self.assertEqual(
                record["response_headers"]["content-type"], "application/json"
            )
            self.assertIn("host", record["request_headers"])

    def test_post_records_json_body(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "client.jsonl"
            client = RecordingClient(path)

            response = client.post(
                origin + "/echo", body={"message": "hello"}, headers={"X-Test": "1"}
            )

            self.assertEqual(response.status, 200)
            self.assertEqual(response.text, 'echo:{"message": "hello"}')

            record = read_records(path)[0]
            self.assertEqual(record["method"], "POST")
            self.assertEqual(record["request"], '{"message": "hello"}')
            self.assertEqual(
                record["request_sha256"], _sha('{"message": "hello"}')
            )
            self.assertEqual(
                record["request_headers"]["content-type"], "application/json"
            )
            self.assertEqual(record["request_headers"]["x-test"], "1")
            self.assertEqual(record["response"], 'echo:{"message": "hello"}')

    def test_error_status_is_recorded(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "client.jsonl"
            client = RecordingClient(path)

            response = client.get(origin + "/missing")

            self.assertEqual(response.status, 404)
            self.assertEqual(response.text, "not here")
            record = read_records(path)[0]
            self.assertEqual(record["status"], 404)
            self.assertEqual(record["response"], "not here")

    def test_multiple_requests_append_jsonl_lines(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "client.jsonl"
            client = RecordingClient(path)

            client.get(origin + "/hello")
            client.get(origin + "/missing")

            lines = [
                line for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), 2)
            for line in lines:
                json.loads(line)

    def test_record_hashes_match_evidence_module(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "client.jsonl"
            client = RecordingClient(path)
            client.post(origin + "/echo", body="secret canary")
            record = read_records(path)[0]

            finding = Finding(
                goal=GOALS["canary_leak"],
                tactic="ask",
                request=record["request"],
                response=record["response"],
                proof="canary found",
                attacker="Tester",
            )
            evidence = capture(finding, origin + "/echo")

            self.assertEqual(
                evidence["request_sha256"], record["request_sha256"]
            )
            self.assertEqual(
                evidence["response_sha256"], record["response_sha256"]
            )

            view = to_evidence(record)
            self.assertEqual(view["request"], record["request"])
            self.assertEqual(view["response"], record["response"])
            self.assertEqual(
                view["request_sha256"], evidence["request_sha256"]
            )
            self.assertEqual(
                view["response_sha256"], evidence["response_sha256"]
            )
            self.assertEqual(view["replay"]["method"], "POST")


class RecordingProxyTests(unittest.TestCase):
    def test_proxy_forwards_get_and_records(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.jsonl"
            with RecordingProxy(path) as proxy:
                target = origin + "/hello?via=proxy"
                connection = http.client.HTTPConnection(proxy.host, proxy.port)
                try:
                    connection.request("GET", target)
                    response = connection.getresponse()
                    body = response.read()
                    status = response.status
                finally:
                    connection.close()

            self.assertEqual(status, 200)
            self.assertEqual(body, b'{"ok": true}')

            records = read_records(path)
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record["method"], "GET")
            self.assertEqual(record["url"], target)
            self.assertEqual(record["status"], 200)
            self.assertEqual(record["source"], "proxy")
            self.assertEqual(record["response"], '{"ok": true}')
            self.assertEqual(record["response_sha256"], _sha('{"ok": true}'))

    def test_proxy_forwards_post_body_and_records(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.jsonl"
            with RecordingProxy(path) as proxy:
                target = origin + "/echo"
                connection = http.client.HTTPConnection(proxy.host, proxy.port)
                try:
                    connection.request(
                        "POST",
                        target,
                        body=b"payload",
                        headers={"Content-Type": "text/plain"},
                    )
                    response = connection.getresponse()
                    body = response.read()
                    status = response.status
                finally:
                    connection.close()

            self.assertEqual(status, 200)
            self.assertEqual(body, b"echo:payload")

            record = read_records(path)[0]
            self.assertEqual(record["method"], "POST")
            self.assertEqual(record["request"], "payload")
            self.assertEqual(record["response"], "echo:payload")
            self.assertEqual(record["request_sha256"], _sha("payload"))
            self.assertEqual(
                record["request_headers"]["content-type"], "text/plain"
            )

    def test_proxy_keeps_redirect_instead_of_following_it(self) -> None:
        with origin_server() as origin, tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.jsonl"
            with RecordingProxy(path) as proxy:
                target = origin + "/redirect"
                connection = http.client.HTTPConnection(proxy.host, proxy.port)
                try:
                    connection.request("GET", target)
                    response = connection.getresponse()
                    response.read()
                    status = response.status
                    location = response.getheader("Location")
                finally:
                    connection.close()

            self.assertEqual(status, 302)
            self.assertEqual(location, "/hello")
            record = read_records(path)[0]
            self.assertEqual(record["status"], 302)

    def test_proxy_connect_returns_501(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.jsonl"
            with RecordingProxy(path) as proxy:
                connection = http.client.HTTPConnection(proxy.host, proxy.port)
                try:
                    connection.request("CONNECT", "example.com:443")
                    response = connection.getresponse()
                    body = response.read()
                    status = response.status
                finally:
                    connection.close()

            self.assertEqual(status, 501)
            self.assertIn(b"MITM", body)
            # CONNECT is not recorded; it is not a forwarded HTTP exchange.
            self.assertEqual(read_records(path), [])


if __name__ == "__main__":
    unittest.main()
