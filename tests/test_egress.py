"""Tests for swarm/egress.py. No Docker and no external network needed."""

from __future__ import annotations

import http.client
import json
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.egress import (  # noqa: E402
    EgressDecision,
    EgressPolicy,
    EgressProxy,
    _split_authority,
)


def _read_jsonl(path: Path) -> list[dict]:
    records: list[dict] = []
    if not path.is_file():
        return records
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


class EgressPolicyTests(unittest.TestCase):
    def test_exact_host_is_allowed(self) -> None:
        policy = EgressPolicy(["api.example.com"])
        self.assertTrue(policy.allows("api.example.com"))
        self.assertTrue(policy.allows("API.EXAMPLE.COM"))
        self.assertTrue(policy.allows("https://api.example.com/v1/chat"))
        self.assertTrue(policy.allows("http://api.example.com:8080/x"))

    def test_plain_entry_does_not_match_subdomains(self) -> None:
        policy = EgressPolicy(["example.com"])
        self.assertFalse(policy.allows("api.example.com"))
        self.assertFalse(policy.allows("evilexample.com"))

    def test_dot_suffix_matches_base_and_subdomains(self) -> None:
        policy = EgressPolicy([".example.com"])
        self.assertTrue(policy.allows("example.com"))
        self.assertTrue(policy.allows("api.example.com"))
        self.assertTrue(policy.allows("deep.api.example.com"))
        self.assertFalse(policy.allows("evilexample.com"))
        self.assertFalse(policy.allows("example.com.evil.test"))

    def test_star_suffix_matches_base_and_subdomains(self) -> None:
        policy = EgressPolicy(["*.example.com"])
        self.assertTrue(policy.allows("example.com"))
        self.assertTrue(policy.allows("api.example.com"))
        self.assertFalse(policy.allows("badexample.com"))

    def test_unknown_host_is_denied(self) -> None:
        policy = EgressPolicy(["api.example.com"])
        decision = policy.check("https://evil.test/steal")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.host, "evil.test")
        self.assertIn("not in the allowlist", decision.reason)

    def test_empty_and_missing_host_are_denied(self) -> None:
        policy = EgressPolicy(["example.com"])
        self.assertFalse(policy.allows(""))
        self.assertFalse(policy.allows("   "))
        decision = policy.check("")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "missing host")

    def test_empty_allowlist_denies_everything(self) -> None:
        policy = EgressPolicy([])
        self.assertFalse(policy.allows("example.com"))

    def test_entries_are_normalised(self) -> None:
        policy = EgressPolicy([" HTTPS://API.Example.COM.:443 "])
        self.assertTrue(policy.allows("api.example.com"))
        self.assertEqual(policy.allowed_hosts, ("api.example.com",))

    def test_bad_entries_raise(self) -> None:
        with self.assertRaises(ValueError):
            EgressPolicy(["   "])
        with self.assertRaises(TypeError):
            EgressPolicy([123])  # type: ignore[list-item]

    def test_from_scope(self) -> None:
        scope = {"limits": {"allowed_hosts": ["a.test", "b.test"]}}
        policy = EgressPolicy.from_scope(scope)
        self.assertTrue(policy.allows("a.test"))
        self.assertTrue(policy.allows("b.test"))
        self.assertFalse(policy.allows("c.test"))

        with self.assertRaises(ValueError):
            EgressPolicy.from_scope({"limits": {}})

    def test_check_writes_a_decision_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "egress.jsonl"
            policy = EgressPolicy(["api.example.com"], log_path=log)

            allowed = policy.check(
                "https://api.example.com/x", method="GET", source="test"
            )
            denied = policy.check("http://evil.test/y", method="POST")

            self.assertTrue(allowed.allowed)
            self.assertFalse(denied.allowed)
            self.assertEqual(allowed.rule, "exact")

            records = _read_jsonl(log)
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]["source"], "test")
            self.assertEqual(records[0]["method"], "GET")
            self.assertTrue(records[0]["allowed"])
            self.assertEqual(records[1]["host"], "evil.test")
            self.assertEqual(records[1]["method"], "POST")
            self.assertFalse(records[1]["allowed"])

    def test_allows_does_not_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "egress.jsonl"
            policy = EgressPolicy(["example.com"], log_path=log)
            policy.allows("example.com")
            self.assertFalse(log.exists())

    def test_decision_as_dict(self) -> None:
        decision = EgressDecision("u", "h", True, "r", "exact")
        self.assertEqual(
            decision.as_dict(),
            {"url": "u", "host": "h", "allowed": True, "reason": "r", "rule": "exact"},
        )


class _UpstreamHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"hello from upstream"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


def _start_upstream() -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1], thread


class _ProxyTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream, self.upstream_port, self.upstream_thread = _start_upstream()
        self.addCleanup(self._stop_upstream)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "egress.jsonl"

    def _stop_upstream(self) -> None:
        self.upstream.shutdown()
        self.upstream_thread.join(timeout=5)
        self.upstream.server_close()

    def _proxy(self, hosts: list[str]) -> EgressProxy:
        proxy = EgressProxy(hosts, log_path=self.log, forward_timeout=5)
        proxy.start()
        self.addCleanup(proxy.stop)
        return proxy


class EgressProxyTests(_ProxyTestBase):
    def test_allowed_http_request_is_forwarded(self) -> None:
        proxy = self._proxy(["127.0.0.1"])
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        self.addCleanup(conn.close)

        target = f"http://127.0.0.1:{self.upstream_port}/hello"
        conn.request("GET", target, headers={"Host": f"127.0.0.1:{self.upstream_port}"})
        response = conn.getresponse()
        body = response.read()

        self.assertEqual(response.status, 200)
        self.assertIn(b"hello from upstream", body)

        records = _read_jsonl(self.log)
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["allowed"])
        self.assertEqual(records[0]["method"], "GET")
        self.assertEqual(records[0]["source"], "proxy")

    def test_blocked_http_request_gets_403_and_is_logged(self) -> None:
        proxy = self._proxy(["127.0.0.1"])
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        self.addCleanup(conn.close)

        conn.request(
            "GET",
            "http://blocked.example/secret",
            headers={"Host": "blocked.example"},
        )
        response = conn.getresponse()
        body = response.read()

        self.assertEqual(response.status, 403)
        self.assertIn(b"Egress blocked", body)

        records = _read_jsonl(self.log)
        self.assertEqual(len(records), 1)
        self.assertFalse(records[0]["allowed"])
        self.assertEqual(records[0]["host"], "blocked.example")

    def test_plain_request_with_host_header_only_is_checked(self) -> None:
        proxy = self._proxy(["127.0.0.1"])
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        self.addCleanup(conn.close)

        conn.request(
            "GET",
            "/hello",
            headers={"Host": f"127.0.0.1:{self.upstream_port}"},
        )
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        response.read()

    def test_blocked_connect_gets_403(self) -> None:
        proxy = self._proxy(["127.0.0.1"])
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        self.addCleanup(conn.close)

        conn.request("CONNECT", "blocked.example:443")
        response = conn.getresponse()
        body = response.read()

        self.assertEqual(response.status, 403)
        self.assertIn(b"Egress blocked", body)

        records = _read_jsonl(self.log)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["method"], "CONNECT")
        self.assertFalse(records[0]["allowed"])

    def test_allowed_connect_tunnels_traffic(self) -> None:
        proxy = self._proxy(["127.0.0.1"])
        authority = f"127.0.0.1:{self.upstream_port}"

        sock = socket.create_connection((proxy.host, proxy.port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()
        )

        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                self.fail("proxy closed the CONNECT response early")
            head += chunk
        self.assertIn(b"200", head.split(b"\r\n", 1)[0])

        sock.sendall(
            b"GET /tunnel HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        self.assertIn(b"hello from upstream", data)

        records = _read_jsonl(self.log)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["method"], "CONNECT")
        self.assertTrue(records[0]["allowed"])

    def test_proxy_url_and_context_manager(self) -> None:
        with EgressProxy(["example.com"]) as proxy:
            self.assertTrue(proxy.url.startswith("http://127.0.0.1:"))
            self.assertGreater(proxy.port, 0)

    def test_proxy_with_no_hosts_denies(self) -> None:
        proxy = self._proxy([])
        conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request("GET", "http://example.com/x", headers={"Host": "example.com"})
        response = conn.getresponse()
        response.read()
        self.assertEqual(response.status, 403)


class AuthorityTests(unittest.TestCase):
    def test_host_and_port(self) -> None:
        self.assertEqual(_split_authority("example.com:8443", 443), ("example.com", 8443))

    def test_default_port(self) -> None:
        self.assertEqual(_split_authority("example.com", 443), ("example.com", 443))

    def test_ipv6(self) -> None:
        self.assertEqual(_split_authority("[::1]:8443", 443), ("::1", 8443))
        self.assertEqual(_split_authority("[::1]", 443), ("::1", 443))

    def test_bad_values(self) -> None:
        with self.assertRaises(ValueError):
            _split_authority("", 443)
        with self.assertRaises(ValueError):
            _split_authority("example.com:notaport", 443)


if __name__ == "__main__":
    unittest.main()
