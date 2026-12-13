"""Tests for the HTTPS-intercepting proxy. No real HTTPS network is used.

``openssl`` is replaced by a small fake that writes the output files the real
command would write, so CA and certificate generation can be tested offline.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.mitm import (  # noqa: E402
    Authority,
    CertificateAuthority,
    MITMError,
    MITMProxy,
    build_record,
    host_allowed,
    parse_connect_target,
    read_request,
    request_url,
)
from swarm.proxy import Recorder, read_records, to_evidence  # noqa: E402


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class FakeOpenSSL:
    """Stand-in for ``subprocess.run`` that writes openssl output files."""

    def __init__(
        self,
        *,
        missing: bool = False,
        fail_subcommand: str | None = None,
        stderr: str = "boom",
    ) -> None:
        self.missing = missing
        self.fail_subcommand = fail_subcommand
        self.stderr = stderr
        self.calls: list[list[str]] = []
        self.extfiles: list[str] = []

    def __call__(self, args, **kwargs):  # type: ignore[no-untyped-def]
        if self.missing:
            raise FileNotFoundError("openssl")
        args = list(args)
        self.calls.append(args)
        subcommand = args[1] if len(args) > 1 else ""
        if self.fail_subcommand == subcommand:
            return subprocess.CompletedProcess(args, 1, "", self.stderr)

        if "-extfile" in args:
            extfile = Path(args[args.index("-extfile") + 1])
            self.extfiles.append(extfile.read_text(encoding="utf-8"))

        for flag in ("-keyout", "-out"):
            if flag in args:
                path = Path(args[args.index(flag) + 1])
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    "-----BEGIN FAKE CERTIFICATE-----\n", encoding="utf-8"
                )
        return subprocess.CompletedProcess(args, 0, "", "")


class ParseConnectTargetTests(unittest.TestCase):
    def test_host_and_port(self) -> None:
        authority = parse_connect_target("api.example.com:8443")
        self.assertEqual(authority.host, "api.example.com")
        self.assertEqual(authority.port, 8443)
        self.assertEqual(authority.netloc, "api.example.com:8443")

    def test_missing_port_defaults_to_443(self) -> None:
        authority = parse_connect_target("api.example.com")
        self.assertEqual(authority.port, 443)
        self.assertEqual(authority.netloc, "api.example.com")

    def test_ipv6(self) -> None:
        authority = parse_connect_target("[::1]:8443")
        self.assertEqual(authority.host, "::1")
        self.assertEqual(authority.port, 8443)
        self.assertEqual(authority.netloc, "[::1]:8443")

        default = parse_connect_target("[2001:db8::1]")
        self.assertEqual(default.host, "2001:db8::1")
        self.assertEqual(default.port, 443)
        self.assertEqual(default.netloc, "[2001:db8::1]")

    def test_whitespace_is_stripped(self) -> None:
        authority = parse_connect_target("  example.com:443  ")
        self.assertEqual(authority.host, "example.com")

    def test_bad_targets_raise(self) -> None:
        for value in ("", "   ", "example.com:notaport", "example.com:0",
                      "example.com:70000", "[::1", "::1:443", "host:443:1"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    parse_connect_target(value)


class HostAllowedTests(unittest.TestCase):
    def test_none_allows_everything(self) -> None:
        self.assertTrue(host_allowed("anything.test", None))

    def test_exact_match(self) -> None:
        entries = ["api.example.com"]
        self.assertTrue(host_allowed("api.example.com", entries))
        self.assertTrue(host_allowed("API.EXAMPLE.COM", entries))
        self.assertFalse(host_allowed("evil.example.com", entries))

    def test_suffix_entries(self) -> None:
        for entry in (".example.com", "*.example.com"):
            with self.subTest(entry=entry):
                self.assertTrue(host_allowed("example.com", [entry]))
                self.assertTrue(host_allowed("api.example.com", [entry]))
                self.assertFalse(host_allowed("evilexample.com", [entry]))
                self.assertFalse(host_allowed("example.com.evil.test", [entry]))

    def test_empty_entries_are_ignored(self) -> None:
        self.assertFalse(host_allowed("example.com", ["  "]))


class CertificateAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ca_dir = Path(self.tmp.name) / "mitm-ca"

    def _ca(self) -> CertificateAuthority:
        return CertificateAuthority(self.ca_dir)

    def test_ensure_creates_ca_with_openssl(self) -> None:
        fake = FakeOpenSSL()
        with mock.patch("swarm.mitm.subprocess.run", fake):
            ca = self._ca()
            path = ca.ensure()

        self.assertEqual(path, ca.ca_cert)
        self.assertTrue(ca.ca_cert.is_file())
        self.assertTrue(ca.ca_key.is_file())
        self.assertEqual(len(fake.calls), 1)
        args = fake.calls[0]
        self.assertEqual(args[0], "openssl")
        self.assertEqual(args[1], "req")
        self.assertIn("-x509", args)
        self.assertIn(str(ca.ca_cert), args)
        self.assertIn(str(ca.ca_key), args)

    def test_ensure_is_idempotent(self) -> None:
        fake = FakeOpenSSL()
        with mock.patch("swarm.mitm.subprocess.run", fake):
            ca = self._ca()
            ca.ensure()
            ca.ensure()
        self.assertEqual(len(fake.calls), 1)

    def test_existing_ca_skips_openssl(self) -> None:
        ca = self._ca()
        ca.directory.mkdir(parents=True)
        ca.ca_cert.write_text("cert", encoding="utf-8")
        ca.ca_key.write_text("key", encoding="utf-8")

        with mock.patch("swarm.mitm.subprocess.run") as run:
            ca.ensure()
        run.assert_not_called()

    def test_cert_for_generates_and_caches(self) -> None:
        fake = FakeOpenSSL()
        with mock.patch("swarm.mitm.subprocess.run", fake):
            ca = self._ca()
            cert, key = ca.cert_for("api.example.com")
            again = ca.cert_for("api.example.com")

        self.assertEqual((cert, key), again)
        self.assertTrue(cert.is_file())
        self.assertTrue(key.is_file())
        self.assertEqual(cert.parent, ca.hosts_dir)
        # CA generation, CSR, then signing.
        self.assertEqual(len(fake.calls), 3)
        signing = fake.calls[-1]
        self.assertEqual(signing[1], "x509")
        self.assertIn("-CA", signing)
        self.assertIn(str(ca.ca_cert), signing)
        self.assertIn(str(ca.ca_key), signing)
        self.assertEqual(len(fake.extfiles), 1)
        self.assertIn("subjectAltName = DNS:api.example.com", fake.extfiles[0])
        self.assertIn("extendedKeyUsage = serverAuth", fake.extfiles[0])

    def test_cert_for_ip_uses_ip_san(self) -> None:
        fake = FakeOpenSSL()
        with mock.patch("swarm.mitm.subprocess.run", fake):
            ca = self._ca()
            cert, _ = ca.cert_for("127.0.0.1")

        self.assertTrue(cert.is_file())
        self.assertIn("subjectAltName = IP:127.0.0.1", fake.extfiles[0])

    def test_cert_paths_stay_inside_hosts_dir(self) -> None:
        fake = FakeOpenSSL()
        with mock.patch("swarm.mitm.subprocess.run", fake):
            ca = self._ca()
            cert, key = ca.cert_for("../../evil.example")

        self.assertEqual(cert.parent, ca.hosts_dir)
        self.assertEqual(key.parent, ca.hosts_dir)

    def test_empty_host_raises(self) -> None:
        with self.assertRaises(ValueError):
            self._ca().cert_for("   ")

    def test_missing_openssl_raises_mitm_error(self) -> None:
        fake = FakeOpenSSL(missing=True)
        with mock.patch("swarm.mitm.subprocess.run", fake):
            with self.assertRaises(MITMError) as caught:
                self._ca().ensure()
        self.assertIn("openssl not found", str(caught.exception))

    def test_failed_openssl_raises_mitm_error(self) -> None:
        fake = FakeOpenSSL(fail_subcommand="req", stderr="bad key")
        with mock.patch("swarm.mitm.subprocess.run", fake):
            with self.assertRaises(MITMError) as caught:
                self._ca().ensure()
        self.assertIn("bad key", str(caught.exception))


class ReadRequestTests(unittest.TestCase):
    def test_get_request(self) -> None:
        raw = (
            b"GET /v1/chat?x=1 HTTP/1.1\r\n"
            b"Host: api.example.com\r\n"
            b"Accept: application/json\r\n"
            b"\r\n"
        )
        request = read_request(io.BytesIO(raw))

        self.assertIsNotNone(request)
        assert request is not None
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.target, "/v1/chat?x=1")
        self.assertEqual(request.header("host"), "api.example.com")
        self.assertEqual(request.body, b"")
        self.assertFalse(request.wants_close)

    def test_post_body_uses_content_length(self) -> None:
        raw = (
            b"POST /echo HTTP/1.1\r\n"
            b"Host: api.example.com\r\n"
            b"Content-Length: 5\r\n"
            b"\r\n"
            b"hello"
        )
        request = read_request(io.BytesIO(raw))

        assert request is not None
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.body, b"hello")

    def test_chunked_body(self) -> None:
        raw = (
            b"POST /echo HTTP/1.1\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"5\r\nhello\r\n"
            b"6\r\n world\r\n"
            b"0\r\n\r\n"
        )
        request = read_request(io.BytesIO(raw))

        assert request is not None
        self.assertEqual(request.body, b"hello world")

    def test_eof_returns_none(self) -> None:
        self.assertIsNone(read_request(io.BytesIO(b"")))

    def test_bad_request_line_raises(self) -> None:
        with self.assertRaises(ValueError):
            read_request(io.BytesIO(b"not-a-request\r\n\r\n"))

    def test_connection_close_is_detected(self) -> None:
        raw = b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n"
        request = read_request(io.BytesIO(raw))
        assert request is not None
        self.assertTrue(request.wants_close)


class RequestUrlTests(unittest.TestCase):
    def test_default_port(self) -> None:
        authority = Authority("api.example.com", 443)
        request = read_request(
            io.BytesIO(b"GET /v1/chat?x=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        )
        assert request is not None
        self.assertEqual(
            request_url(authority, request),
            "https://api.example.com/v1/chat?x=1",
        )

    def test_non_default_port(self) -> None:
        authority = Authority("api.example.com", 8443)
        request = read_request(
            io.BytesIO(b"GET /health HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        )
        assert request is not None
        self.assertEqual(
            request_url(authority, request),
            "https://api.example.com:8443/health",
        )


class RecordFormatTests(unittest.TestCase):
    def test_record_matches_proxy_and_evidence_format(self) -> None:
        record = build_record(
            method="post",
            url="https://api.example.com/v1/chat",
            status=200,
            request_headers=[
                ("Host", "api.example.com"),
                ("Content-Type", "application/json"),
            ],
            response_headers=[("Content-Type", "application/json")],
            request_body=b'{"message": "hi"}',
            response_body=b'{"reply": "hello"}',
        )

        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["source"], "mitm")
        self.assertEqual(record["request"], '{"message": "hi"}')
        self.assertEqual(record["response"], '{"reply": "hello"}')
        self.assertEqual(record["request_sha256"], _sha('{"message": "hi"}'))
        self.assertEqual(record["response_sha256"], _sha('{"reply": "hello"}'))
        self.assertEqual(record["request_encoding"], "utf-8")
        self.assertEqual(
            record["request_headers"]["content-type"], "application/json"
        )
        self.assertEqual(record["request_size"], len(b'{"message": "hi"}'))

        evidence = to_evidence(record)
        self.assertEqual(evidence["request_sha256"], record["request_sha256"])
        self.assertEqual(evidence["response_sha256"], record["response_sha256"])
        self.assertEqual(evidence["replay"]["method"], "POST")
        self.assertEqual(evidence["replay"]["body"], '{"message": "hi"}')

    def test_binary_body_is_base64_and_hashed_as_stored(self) -> None:
        record = build_record(
            method="GET",
            url="https://api.example.com/image",
            status=200,
            request_headers=[],
            response_headers=[],
            request_body=None,
            response_body=b"\xff\x00\x01",
        )

        self.assertEqual(record["response_encoding"], "base64")
        self.assertEqual(record["response"], "/wAB")
        self.assertEqual(record["response_sha256"], _sha("/wAB"))

    def test_record_round_trips_through_jsonl(self) -> None:
        record = build_record(
            method="GET",
            url="https://api.example.com/hello",
            status=204,
            request_headers=[("Host", "api.example.com")],
            response_headers=[],
            request_body=b"",
            response_body=b"",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mitm.jsonl"
            Recorder(path).write(record)
            lines = [
                line
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), 1)
            loaded = json.loads(lines[0])
            self.assertEqual(loaded, record)
            self.assertEqual(read_records(path), [record])


class MITMProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ca_dir = Path(self.tmp.name) / "mitm-ca"
        self.log = Path(self.tmp.name) / "mitm.jsonl"

    def test_ca_path_and_url_before_start(self) -> None:
        proxy = MITMProxy(self.log, ca_dir=self.ca_dir)
        self.addCleanup(proxy.stop)

        self.assertEqual(proxy.ca_path, self.ca_dir / "ca.pem")
        self.assertEqual(proxy.ca_dir, self.ca_dir)
        self.assertTrue(proxy.url.startswith("http://127.0.0.1:"))
        self.assertGreater(proxy.port, 0)
        self.assertFalse(proxy.ca_path.exists())

    def test_start_generates_ca_and_stop_closes(self) -> None:
        fake = FakeOpenSSL()
        with mock.patch("swarm.mitm.subprocess.run", fake):
            proxy = MITMProxy(self.log, ca_dir=self.ca_dir)
            proxy.start()
            try:
                self.assertTrue(proxy.ca_path.is_file())
                self.assertIsNotNone(proxy._thread)
            finally:
                proxy.stop()

        self.assertIsNone(proxy._thread)
        self.assertEqual(len(fake.calls), 1)

    def test_stop_without_start_does_not_hang(self) -> None:
        proxy = MITMProxy(self.log, ca_dir=self.ca_dir)
        proxy.stop()

    def test_allow_list_is_stored(self) -> None:
        proxy = MITMProxy(
            self.log, ca_dir=self.ca_dir, allowed_hosts=[".example.com"]
        )
        self.addCleanup(proxy.stop)
        self.assertEqual(proxy.allowed_hosts, (".example.com",))
        self.assertTrue(host_allowed("api.example.com", proxy.allowed_hosts))
        self.assertFalse(host_allowed("evil.test", proxy.allowed_hosts))


if __name__ == "__main__":
    unittest.main()
