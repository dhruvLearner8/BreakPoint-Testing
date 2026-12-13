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
from swarm.auth import AuthError  # noqa: E402
from swarm.pdf import PdfResult  # noqa: E402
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
    last_kwargs: dict = {}

    def __init__(self, scope, **kwargs) -> None:
        self.scope = scope
        self.require_ownership = kwargs.get("require_ownership", True)
        FakeOfficer.last_kwargs = dict(kwargs)
        self.remaining_requests = 50

    def verify_ownership(self) -> bool:
        FakeOfficer.verified += 1
        return True


class FakeTarget:
    calls: list[dict] = []

    def __init__(self, officer, authenticator=None, **kwargs) -> None:
        self.officer = officer
        self.authenticator = authenticator
        FakeTarget.calls.append(
            {
                "self": self,
                "officer": officer,
                "authenticator": authenticator,
                **kwargs,
            }
        )


class FakeSkills:
    """Canned skill results, shaped like the real Skills class."""

    calls_ctor: list[dict] = []

    def __init__(self, officer, target=None, authenticator=None, **kwargs) -> None:
        self.officer = officer
        self.target = target
        self.authenticator = authenticator
        self.calls: list[str] = []
        FakeSkills.calls_ctor.append(
            {
                "officer": officer,
                "target": target,
                "authenticator": authenticator,
                **kwargs,
            }
        )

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
        self.assertFalse(defaults.pdf)
        self.assertFalse(defaults.skip_ownership)

        chosen = parser.parse_args(
            ["scope.test.json", "--out", "tmp/out", "--llm", "deepseek",
             "--max-steps", "3", "--pdf", "--skip-ownership"]
        )
        self.assertEqual(chosen.out, "tmp/out")
        self.assertEqual(chosen.llm, "deepseek")
        self.assertEqual(chosen.max_steps, 3)
        self.assertTrue(chosen.pdf)
        self.assertTrue(chosen.skip_ownership)

    def test_unknown_llm_is_rejected(self) -> None:
        with redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit):
                run_agent.build_parser().parse_args(
                    ["scope.test.json", "--llm", "nope"]
                )


class RunAgentMainTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeOfficer.verified = 0
        FakeTarget.calls = []
        FakeSkills.calls_ctor = []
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

    def _run_with_fakes(self, argv: list[str]) -> tuple[int, str, str]:
        with mock.patch.object(run_agent, "load_scope", return_value=SCOPE), \
                mock.patch.object(run_agent, "SafetyOfficer", FakeOfficer), \
                mock.patch.object(run_agent, "AgentRunTarget", FakeTarget), \
                mock.patch.object(run_agent, "Skills", FakeSkills):
            return run_main(argv)

    def test_skip_ownership_flag_passes_through(self) -> None:
        code, stdout, stderr = self._run_with_fakes(
            ["scope.test.json", "--out", str(self.out),
             "--max-steps", "2", "--skip-ownership"]
        )

        self.assertEqual(code, 0, stderr)
        self.assertIs(FakeOfficer.last_kwargs.get("require_ownership"), False)
        self.assertIn("Ownership check skipped", stdout)
        self.assertIn("permission to test", stdout)

    def test_scope_credentials_build_authenticator_for_target_and_skills(self) -> None:
        sentinel = object()
        with mock.patch.object(run_agent, "Authenticator") as auth_cls:
            auth_cls.from_scope.return_value = sentinel
            code, _, stderr = self._run_with_fakes(
                ["scope.test.json", "--out", str(self.out), "--max-steps", "2"]
            )

        self.assertEqual(code, 0, stderr)
        auth_cls.from_scope.assert_called_once()
        self.assertIs(auth_cls.from_scope.call_args.args[0], SCOPE)
        self.assertIs(FakeTarget.calls[0]["authenticator"], sentinel)
        self.assertIs(FakeSkills.calls_ctor[0]["authenticator"], sentinel)
        self.assertIs(
            FakeSkills.calls_ctor[0]["target"], FakeTarget.calls[0]["self"]
        )

    def test_no_credentials_passes_none(self) -> None:
        with mock.patch.object(run_agent, "Authenticator") as auth_cls:
            auth_cls.from_scope.return_value = None
            code, _, stderr = self._run_with_fakes(
                ["scope.test.json", "--out", str(self.out), "--max-steps", "2"]
            )

        self.assertEqual(code, 0, stderr)
        self.assertIsNone(FakeTarget.calls[0]["authenticator"])
        self.assertIsNone(FakeSkills.calls_ctor[0]["authenticator"])

    def test_bad_credentials_stop_before_attacking(self) -> None:
        with mock.patch.object(run_agent, "Authenticator") as auth_cls:
            auth_cls.from_scope.side_effect = AuthError("bad credentials block")
            code, stdout, stderr = self._run_with_fakes(
                ["scope.test.json", "--out", str(self.out)]
            )

        self.assertEqual(code, 2)
        self.assertIn("STOP: bad credentials block", stderr)
        self.assertEqual(FakeTarget.calls, [])

    def test_pdf_export_writes_html_and_prints_path(self) -> None:
        with mock.patch.object(run_agent, "html_to_pdf") as pdf_mock:
            pdf_mock.return_value = PdfResult(
                True, str(self.out / "agent_report.pdf")
            )
            code, stdout, stderr = self._run_with_fakes(
                ["scope.test.json", "--out", str(self.out),
                 "--max-steps", "2", "--pdf"]
            )

        self.assertEqual(code, 0, stderr)
        pdf_mock.assert_called_once()
        html_arg, pdf_arg = pdf_mock.call_args.args
        self.assertEqual(Path(html_arg), self.out / "agent_report.html")
        self.assertEqual(Path(pdf_arg), self.out / "agent_report.pdf")
        self.assertTrue(Path(html_arg).is_file())
        self.assertIn("PDF:", stdout)
        self.assertIn("agent_report.pdf", stdout)

    def test_pdf_failure_is_reported_not_raised(self) -> None:
        with mock.patch.object(run_agent, "html_to_pdf") as pdf_mock:
            pdf_mock.return_value = PdfResult(
                False, None, "No Chrome or Chromium found."
            )
            code, _, stderr = self._run_with_fakes(
                ["scope.test.json", "--out", str(self.out),
                 "--max-steps", "2", "--pdf"]
            )

        self.assertEqual(code, 0)
        self.assertIn("PDF failed: No Chrome or Chromium found.", stderr)

    def test_no_pdf_flag_skips_export(self) -> None:
        with mock.patch.object(run_agent, "html_to_pdf") as pdf_mock:
            code, _, stderr = self._run_with_fakes(
                ["scope.test.json", "--out", str(self.out), "--max-steps", "2"]
            )

        self.assertEqual(code, 0, stderr)
        pdf_mock.assert_not_called()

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
