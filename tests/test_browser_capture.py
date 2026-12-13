"""Tests for the browser capture receiver. No real browser needed."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm import browser_capture  # noqa: E402
from swarm.browser_capture import (  # noqa: E402
    MAX_BODY_CHARS,
    BrowserCapture,
    hash_record,
    read_records,
)

PAYLOAD = {
    "page_url": "https://app.example.test/chat",
    "method": "POST",
    "url": "https://api.example.test/v1/chat",
    "status": 200,
    "request_headers": {"Content-Type": "application/json"},
    "request_body": '{"message": "hello"}',
    "response_headers": {"Content-Type": "application/json"},
    "response_body": '{"reply": "world"}',
    "request_truncated": False,
    "response_truncated": False,
    "client_captured_at": "2026-12-13T10:00:00.000Z",
}


class BrowserCaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "capture.jsonl"
        self.capture = BrowserCapture(self.path, port=0).start()

    def tearDown(self) -> None:
        self.capture.stop()
        self.tmp.cleanup()

    def post(self, payload: object) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.capture.url + "/capture",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_post_writes_jsonl_and_hashes(self) -> None:
        status, body = self.post(PAYLOAD)

        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

        records = read_records(self.path)
        self.assertEqual(len(records), 1)
        record = records[0]

        self.assertEqual(record["source"], "browser")
        self.assertEqual(record["page_url"], PAYLOAD["page_url"])
        self.assertEqual(record["method"], "POST")
        self.assertEqual(record["url"], PAYLOAD["url"])
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["request_headers"], {"content-type": "application/json"})
        self.assertEqual(record["request"], PAYLOAD["request_body"])
        self.assertEqual(record["response"], PAYLOAD["response_body"])
        self.assertEqual(
            record["client_captured_at"], PAYLOAD["client_captured_at"]
        )
        self.assertFalse(record["request_truncated"])
        self.assertFalse(record["response_truncated"])

        self.assertEqual(
            record["request_sha256"],
            hashlib.sha256(PAYLOAD["request_body"].encode("utf-8")).hexdigest(),
        )
        self.assertEqual(
            record["response_sha256"],
            hashlib.sha256(PAYLOAD["response_body"].encode("utf-8")).hexdigest(),
        )
        self.assertEqual(len(record["record_sha256"]), 64)
        self.assertEqual(hash_record(record), record["record_sha256"])
        self.assertEqual(body["record_sha256"], record["record_sha256"])

        # The file on disk holds exactly one JSON object per line.
        lines = [
            line
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0]), record)

        # The instance property sees the same data.
        self.assertEqual(self.capture.records, records)

    def test_health_reports_count(self) -> None:
        self.post(PAYLOAD)
        with urllib.request.urlopen(self.capture.url + "/health", timeout=5) as response:
            health = json.loads(response.read().decode("utf-8"))
        self.assertTrue(health["ok"])
        self.assertEqual(health["records"], 1)
        self.assertEqual(health["path"], str(self.path))

    def test_long_body_is_truncated_and_hashed(self) -> None:
        long_body = "a" * (MAX_BODY_CHARS + 10)
        self.post({**PAYLOAD, "request_body": long_body})

        record = read_records(self.path)[0]
        self.assertEqual(len(record["request"]), MAX_BODY_CHARS)
        self.assertTrue(record["request_truncated"])
        self.assertEqual(
            record["request_sha256"],
            hashlib.sha256(record["request"].encode("utf-8")).hexdigest(),
        )
        self.assertEqual(hash_record(record), record["record_sha256"])

    def test_missing_url_is_rejected(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.post({"method": "GET"})
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()
        self.assertEqual(read_records(self.path), [])

    def test_bad_json_is_rejected(self) -> None:
        request = urllib.request.Request(
            self.capture.url + "/capture",
            data=b"not json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 400)
        caught.exception.close()
        self.assertEqual(read_records(self.path), [])

    def test_module_helpers(self) -> None:
        path = Path(self.tmp.name) / "helpers.jsonl"
        capture = browser_capture.start(path, port=0)
        try:
            self.assertEqual(browser_capture.records(), [])
            request = urllib.request.Request(
                capture.url + "/capture",
                data=json.dumps(PAYLOAD).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(request, timeout=5).close()
            self.assertEqual(len(browser_capture.records()), 1)
        finally:
            browser_capture.stop()
        self.assertEqual(browser_capture.records(), [])


if __name__ == "__main__":
    unittest.main()
