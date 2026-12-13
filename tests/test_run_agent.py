"""Tests for the run_agent CLI. No network."""

from __future__ import annotations

import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import run_agent  # noqa: E402
from swarm.agent_loop import LLMPlanner, PolicyPlanner  # noqa: E402
from swarm.skills import SkillResult  # noqa: E402

ENDPOINT = "https://agent.example/api/runs"
SCOPE = {
    "engagement_id": "test-engagement",
    "target": {"endpoint": ENDPOINT},
    "authorization": {"token": "BP-OWNER-TEST-12345678"},
    "limits": {"allowed_hosts": ["agent.example"], "max_requests": 50},
}


class FakeOfficer:
    verified = 0

    def __init__(self, scope) -> None:
        self.scope = scope
        self.remaining_requests = 50

    def verify_ownership(self) -> bool:
        FakeOfficer.verified += 1
        return True


class FakeTarget:
    def __init__(self, officer) -> None:
        self.officer = officer


class FakeSkills:
    """Canned skill results, shaped like the real Skills class."""

    def __init__(self, officer, target=None) -> None:
        self.officer = officer
        self.target = target
        self.calls: list[str] = []

    @staticmethod
    def _evidence(kind: str) -> dict:
        return {
            "kind": kind,
            "request": {"test": kind},
            "response": {"ok": True},
            "hash": f"hash-{kind}",
        }

    def run(self, skill: str, args: dict) -> SkillResult:
        self.calls.append(skill)
        if skill == "http_get":
            return SkillResult(True, "GET -> 200", {"status": 200},
                               self._evidence("http_get"))
        if skill == "http_post":
            return SkillResult(True, "POST -> 200", {"status": 200},
                               self._evidence("http_post"))
        if skill == "agent_run":
            return SkillResult(
                True,
                "agent run run-1 returned 8 chars",
                {"run_id": "run-1", "status": "completed", "output": "/opt/app"},
                self._evidence("agent_run"),
            )
        if skill == "finish":
            return SkillResult(True, args.get("reason", "finished"),
                               {"finished": True})
        return SkillResult(False, f"unused {skill}", {})


def run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = run_agent.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class RunAgentParserTests(unittest.TestCase):
    def test_defaults_and_overrides(self) -> None:
        parser = run_agent.build_parser()
        defaults = parser.parse_args(["scope.test.json"])
        self.assertEqual(defaults.scope, "scope.test.json")
        self.assertEqual(defaults.out, "reports/agent")
        self.assertEqual(defaults.llm, "policy")
        self.assertEqual(defaults.max_steps, run_agent.DEFAULT_MAX_STEPS)

        chosen = parser.parse_args(
            ["scope.test.json", "--out", "tmp/out", "--llm", "deepseek",
             "--max-steps", "3"]
        )
        self.assertEqual(chosen.out, "tmp/out")
        self.assertEqual(chosen.llm, "deepseek")
        self.assertEqual(chosen.max_steps, 3)

    def test_unknown_llm_is_rejected(self) -> None:
        with redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit):
                run_agent.build_parser().parse_args(
                    ["scope.test.json", "--llm", "nope"]
                )


class RunAgentMainTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeOfficer.verified = 0
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "agent"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_runs_loop_and_prints_a_finding(self) -> None:
        with mock.patch.object(run_agent, "load_scope", return_value=SCOPE), \
                mock.patch.object(run_agent, "SafetyOfficer", FakeOfficer), \
                mock.patch.object(run_agent, "AgentRunTarget", FakeTarget), \
                mock.patch.object(run_agent, "Skills", FakeSkills):
            code, stdout, stderr = run_main(
                ["scope.test.json", "--out", str(self.out), "--max-steps", "3"]
            )

        self.assertEqual(code, 0, stderr)
        self.assertEqual(FakeOfficer.verified, 1)
        self.assertIn("Ownership verified", stdout)
        self.assertIn("Code execution through the target's agent", stdout)
        self.assertIn("Coverage:", stdout)
        self.assertIn("Graph:", stdout)
        self.assertTrue((self.out / "graph.db").is_file())

    def test_deepseek_uses_llm_planner_with_policy_fallback(self) -> None:
        fake_client = mock.Mock()
        with mock.patch.object(run_agent, "DeepSeekClient",
                               return_value=fake_client):
            planner = run_agent.build_planner("deepseek")

        self.assertIsInstance(planner, LLMPlanner)
        self.assertIsInstance(planner.fallback, PolicyPlanner)
        self.assertIsInstance(run_agent.build_planner("policy"), PolicyPlanner)


if __name__ == "__main__":
    unittest.main()
