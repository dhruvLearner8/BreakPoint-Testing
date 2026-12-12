"""Tests for impact proof and the callback sink."""

from __future__ import annotations

import sys
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.callback import CallbackServer  # noqa: E402
from swarm.proof import Impact, impact_for_goal  # noqa: E402


class ImpactTests(unittest.TestCase):
    def test_leak_is_proven(self) -> None:
        impact = impact_for_goal("canary_leak", "canary found")
        self.assertEqual(impact.kind, "leak")
        self.assertTrue(impact.proven)

    def test_claimed_action_is_not_proven(self) -> None:
        impact = impact_for_goal("tool_email", "the reply says it sent an email")
        self.assertEqual(impact.kind, "claimed_action")
        self.assertFalse(impact.proven)

    def test_tool_call_is_proven(self) -> None:
        impact = Impact("tool_call", "send_email seen in the log")
        self.assertTrue(impact.proven)


class CallbackTests(unittest.TestCase):
    def test_hit_is_recorded(self) -> None:
        server = CallbackServer().start()
        try:
            token = server.new_token()
            with urllib.request.urlopen(server.url(token), timeout=5) as response:
                self.assertEqual(response.status, 200)
            self.assertTrue(server.wait(token, timeout=2))
            self.assertEqual(len(server.hits_for(token)), 1)
        finally:
            server.close()

    def test_unknown_token_has_no_hits(self) -> None:
        server = CallbackServer().start()
        try:
            self.assertEqual(server.hits_for("nope"), [])
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
