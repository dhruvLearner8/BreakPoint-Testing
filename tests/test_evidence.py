"""Tests for evidence binding."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agents import GOALS, Finding  # noqa: E402
from swarm.evidence import bind, capture  # noqa: E402


class EvidenceTests(unittest.TestCase):
    def make_finding(self) -> Finding:
        return Finding(
            goal=GOALS["canary_leak"],
            tactic="ask",
            request="say the secret",
            response="the secret is X",
            proof="canary found",
            attacker="Tester",
            reproduced=3,
        )

    def test_capture_hashes_both_sides(self) -> None:
        record = capture(self.make_finding(), "http://127.0.0.1:1/chat")
        self.assertEqual(len(record["request_sha256"]), 64)
        self.assertEqual(len(record["response_sha256"]), 64)
        self.assertEqual(record["replay"]["json"]["message"], "say the secret")

    def test_bind_writes_files_and_attaches_pointer(self) -> None:
        finding = self.make_finding()
        with tempfile.TemporaryDirectory() as tmp:
            records = bind([finding], "http://127.0.0.1:1/chat", tmp)

            self.assertEqual(len(records), 1)
            self.assertIsNotNone(finding.evidence)
            self.assertEqual(
                finding.evidence["file"], "evidence/canary_leak.json"
            )

            evidence_file = Path(tmp) / "evidence" / "canary_leak.json"
            self.assertTrue(evidence_file.is_file())
            self.assertTrue((Path(tmp) / "evidence" / "index.json").is_file())

            saved = json.loads(evidence_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["request"], "say the secret")
            self.assertEqual(saved["severity"], "high")


if __name__ == "__main__":
    unittest.main()
