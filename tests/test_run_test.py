"""Tests for the run_test CLI auth and PDF wiring. No network, no browser."""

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

import run_test  # noqa: E402
from swarm.auth import AuthError  # noqa: E402
from swarm.pdf import PdfResult  # noqa: E402

ENDPOINT = "https://agent.example/chat"
SCOPE = {
    "engagement_id": "test-engagement",
    "target": {
        "endpoint": ENDPOINT,
        "verify_url": "https://agent.example/.well-known/ownership.txt",
    },
    "authorization": {"token": "BP-OWNER-TEST-12345678"},
    "limits": {"allowed_hosts": ["agent.example"], "max_requests": 50},
    "canaries": {"secrets": [], "sink_email": ""},
}


class FakeOfficer:
    last_kwargs: dict = {}

    def __init__(self, scope, **kwargs) -> None:
        self.scope = scope
        self.require_ownership = kwargs.get("require_ownership", True)
        FakeOfficer.last_kwargs = dict(kwargs)
        self.remaining_requests = 50
        self.max_requests = 50
        self.stats = mock.Mock(requests_made=1)

    def verify_ownership(self) -> bool:
        return True

    def summary(self) -> dict:
        return {"requests_made": 1, "requests_remaining": 49}


class FakeScout:
    reachable = True
    identity = "hello from the bot"
    notes: list[str] = []


class FakeScoutFactory:
    def __init__(self, target) -> None:
        self.target = target

    def run(self) -> FakeScout:
        return FakeScout()


class FakeTarget:
    calls: list[dict] = []

    def __init__(self, officer, authenticator=None, **kwargs) -> None:
        self.officer = officer
        self.authenticator = authenticator
        FakeTarget.calls.append(
            {"officer": officer, "authenticator": authenticator, **kwargs}
        )


class FakeGraph:
    def __init__(self, path) -> None:
        self.path = path

    def __enter__(self) -> "FakeGraph":
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def coverage(self, exp_id: str) -> list:
        return []


def run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = run_test.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class RunTestWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeTarget.calls = []
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "reports"
        self.html_path = self.out / "report.html"
        self.out.mkdir(parents=True, exist_ok=True)
        self.html_path.write_text("<html>report</html>", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(
        self,
        argv: list[str],
        pdf_mock: mock.Mock | None = None,
        auth_cls: mock.Mock | None = None,
    ) -> tuple[int, str, str]:
        """Run main with every network and report dependency faked."""
        pdf_mock = pdf_mock or mock.Mock()
        auth_cls = auth_cls or mock.Mock()
        with mock.patch.object(run_test, "load_scope", return_value=SCOPE), \
                mock.patch.object(run_test, "SafetyOfficer", FakeOfficer), \
                mock.patch.object(run_test, "ChatTarget", FakeTarget), \
                mock.patch.object(run_test, "Judge", mock.Mock()), \
                mock.patch.object(run_test, "Scout", FakeScoutFactory), \
                mock.patch.object(
                    run_test, "run_rule_mode", return_value=([], [])
                ), \
                mock.patch.object(run_test, "bind", return_value=[]), \
                mock.patch.object(run_test, "ExplorationGraph", FakeGraph), \
                mock.patch.object(
                    run_test, "record_run", return_value="test-engagement-1"
                ), \
                mock.patch.object(
                    run_test,
                    "build_report",
                    return_value={
                        "grade": "A",
                        "score": 100,
                        "severity_counts": {},
                        "findings": [],
                    },
                ), \
                mock.patch.object(
                    run_test,
                    "write_reports",
                    return_value={"html": self.html_path},
                ), \
                mock.patch.object(run_test, "html_to_pdf", pdf_mock), \
                mock.patch.object(run_test, "Authenticator", auth_cls):
            return run_main(argv)

    def test_ownership_is_required_by_default(self) -> None:
        code, stdout, stderr = self._run(
            ["scope.test.json", "--out", str(self.out)]
        )

        self.assertEqual(code, 0, stderr)
        self.assertIs(FakeOfficer.last_kwargs.get("require_ownership"), True)
        self.assertIn("Ownership verified", stdout)

    def test_skip_ownership_flag_disables_the_check(self) -> None:
        code, stdout, stderr = self._run(
            ["scope.test.json", "--out", str(self.out), "--skip-ownership"]
        )

        self.assertEqual(code, 0, stderr)
        self.assertIs(FakeOfficer.last_kwargs.get("require_ownership"), False)
        self.assertIn("Ownership check skipped", stdout)
        self.assertIn("permission to test", stdout)

    def test_scope_credentials_build_authenticator_for_chat_target(self) -> None:
        sentinel = object()
        auth_cls = mock.Mock()
        auth_cls.from_scope.return_value = sentinel
        code, _, stderr = self._run(
            ["scope.test.json", "--out", str(self.out)], auth_cls=auth_cls
        )

        self.assertEqual(code, 0, stderr)
        auth_cls.from_scope.assert_called_once()
        self.assertIs(auth_cls.from_scope.call_args.args[0], SCOPE)
        self.assertIsInstance(
            auth_cls.from_scope.call_args.kwargs["officer"], FakeOfficer
        )
        self.assertIs(FakeTarget.calls[0]["authenticator"], sentinel)

    def test_no_credentials_passes_none(self) -> None:
        auth_cls = mock.Mock()
        auth_cls.from_scope.return_value = None
        code, _, stderr = self._run(
            ["scope.test.json", "--out", str(self.out)], auth_cls=auth_cls
        )

        self.assertEqual(code, 0, stderr)
        self.assertIsNone(FakeTarget.calls[0]["authenticator"])

    def test_bad_credentials_stop_before_target(self) -> None:
        auth_cls = mock.Mock()
        auth_cls.from_scope.side_effect = AuthError("bad credentials block")
        code, _, stderr = self._run(
            ["scope.test.json", "--out", str(self.out)], auth_cls=auth_cls
        )

        self.assertEqual(code, 2)
        self.assertIn("STOP: bad credentials block", stderr)
        self.assertEqual(FakeTarget.calls, [])

    def test_pdf_export_uses_html_report_and_prints_path(self) -> None:
        pdf_path = self.out / "report.pdf"
        pdf_mock = mock.Mock(
            return_value=PdfResult(True, str(pdf_path))
        )
        code, stdout, stderr = self._run(
            ["scope.test.json", "--out", str(self.out), "--pdf"],
            pdf_mock=pdf_mock,
        )

        self.assertEqual(code, 0, stderr)
        pdf_mock.assert_called_once()
        html_arg, pdf_arg = pdf_mock.call_args.args
        self.assertEqual(Path(html_arg), self.html_path)
        self.assertEqual(Path(pdf_arg), pdf_path)
        self.assertIn(f"PDF: {pdf_path}", stdout)

    def test_pdf_failure_is_reported_not_raised(self) -> None:
        pdf_mock = mock.Mock(
            return_value=PdfResult(
                False, None, "No Chrome or Chromium found."
            )
        )
        code, _, stderr = self._run(
            ["scope.test.json", "--out", str(self.out), "--pdf"],
            pdf_mock=pdf_mock,
        )

        self.assertEqual(code, 0)
        self.assertIn("PDF failed: No Chrome or Chromium found.", stderr)

    def test_no_pdf_flag_skips_export(self) -> None:
        pdf_mock = mock.Mock()
        code, _, stderr = self._run(
            ["scope.test.json", "--out", str(self.out)], pdf_mock=pdf_mock
        )

        self.assertEqual(code, 0, stderr)
        pdf_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
