"""Tests for HTML to PDF export.

No browser is needed. ``find_browser`` and ``subprocess.run`` are mocked.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm import pdf  # noqa: E402
from swarm.browser import BrowserNotFound  # noqa: E402
from swarm.pdf import PdfResult, build_command, html_to_pdf  # noqa: E402


def _completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def _write_pdf(cmd: list[str]) -> None:
    for arg in cmd:
        if arg.startswith("--print-to-pdf="):
            Path(arg.split("=", 1)[1]).write_bytes(b"%PDF-1.4 test")


class BuildCommandTests(unittest.TestCase):
    def test_headless_print_flags_and_url_last(self) -> None:
        cmd = build_command("/x/chrome", "file:///tmp/report.html", "/tmp/out.pdf")
        self.assertEqual(cmd[0], "/x/chrome")
        self.assertIn("--headless=new", cmd)
        self.assertIn("--print-to-pdf=/tmp/out.pdf", cmd)
        self.assertEqual(cmd[-1], "file:///tmp/report.html")
        self.assertFalse(any(arg.startswith("--dump-dom") for arg in cmd))


class HtmlToPdfTests(unittest.TestCase):
    def _setup(self, tmp: str) -> tuple[Path, Path]:
        html = Path(tmp) / "report.html"
        html.write_text("<html><body>hi</body></html>", encoding="utf-8")
        return html, Path(tmp) / "report.pdf"

    def test_success_writes_pdf_and_returns_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess, "run", side_effect=lambda cmd, **kw: (
                        _write_pdf(cmd), _completed()
                    )[1]
                ) as run:
                    result = html_to_pdf(html, out, timeout=12)

            self.assertIsInstance(result, PdfResult)
            self.assertTrue(result.ok)
            self.assertEqual(result.path, str(out.resolve()))
            self.assertIsNone(result.error)
            self.assertTrue(out.is_file())

            kwargs = run.call_args.kwargs
            self.assertEqual(kwargs["timeout"], 12)
            self.assertTrue(kwargs["capture_output"])
            self.assertTrue(kwargs["text"])
            self.assertFalse(kwargs["check"])

    def test_command_targets_file_url_and_output_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess, "run", side_effect=lambda cmd, **kw: (
                        _write_pdf(cmd), _completed()
                    )[1]
                ) as run:
                    html_to_pdf(html, out)

            cmd = run.call_args.args[0]
            self.assertEqual(cmd[0], "/x/chrome")
            self.assertIn(f"--print-to-pdf={out.resolve()}", cmd)
            self.assertEqual(cmd[-1], html.resolve().as_uri())
            self.assertTrue(cmd[-1].startswith("file://"))

    def test_parent_folder_is_created(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, _ = self._setup(tmp)
            out = Path(tmp) / "nested" / "deep" / "report.pdf"
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess, "run", side_effect=lambda cmd, **kw: (
                        _write_pdf(cmd), _completed()
                    )[1]
                ):
                    result = html_to_pdf(html, out)

            self.assertTrue(result.ok)
            self.assertTrue(out.is_file())

    def test_missing_html_returns_error_without_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.html"
            with mock.patch.object(pdf.subprocess, "run") as run:
                result = html_to_pdf(missing, Path(tmp) / "out.pdf")

            self.assertFalse(result.ok)
            self.assertIsNone(result.path)
            self.assertIn("HTML file not found", result.error)
            run.assert_not_called()

    def test_missing_browser_returns_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(
                pdf, "find_browser", side_effect=BrowserNotFound("No Chrome or Chromium found.")
            ):
                with mock.patch.object(pdf.subprocess, "run") as run:
                    result = html_to_pdf(html, out)

            self.assertFalse(result.ok)
            self.assertIsNone(result.path)
            self.assertIn("No Chrome or Chromium", result.error)
            run.assert_not_called()

    def test_timeout_is_reported_not_raised(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(["chrome"], 5),
                ):
                    result = html_to_pdf(html, out, timeout=5)

            self.assertFalse(result.ok)
            self.assertIsNone(result.path)
            self.assertIn("timed out after 5", result.error)

    def test_os_error_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess, "run", side_effect=OSError("boom")
                ):
                    result = html_to_pdf(html, out)

            self.assertFalse(result.ok)
            self.assertIn("could not run browser", result.error)
            self.assertIn("boom", result.error)

    def test_nonzero_exit_reports_last_stderr_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess,
                    "run",
                    return_value=_completed(
                        returncode=1, stderr="ERROR: bad flag\nfinal line\n"
                    ),
                ):
                    result = html_to_pdf(html, out)

            self.assertFalse(result.ok)
            self.assertEqual(result.error, "final line")

    def test_nonzero_exit_without_stderr_has_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess, "run", return_value=_completed(returncode=2)
                ):
                    result = html_to_pdf(html, out)

            self.assertIn("exited with code 2", result.error)

    def test_zero_exit_without_file_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess, "run", return_value=_completed()
                ):
                    result = html_to_pdf(html, out)

            self.assertFalse(result.ok)
            self.assertIsNone(result.path)
            self.assertEqual(result.error, "browser produced no PDF")

    def test_zero_exit_with_empty_file_is_an_error(self) -> None:
        def fake_run(cmd, **kwargs):
            for arg in cmd:
                if arg.startswith("--print-to-pdf="):
                    Path(arg.split("=", 1)[1]).write_bytes(b"")
            return _completed()

        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(pdf.subprocess, "run", side_effect=fake_run):
                    result = html_to_pdf(html, out)

            self.assertFalse(result.ok)
            self.assertEqual(result.error, "browser produced no PDF")

    def test_stderr_is_trimmed_and_capped(self) -> None:
        long_line = "x" * 500
        with tempfile.TemporaryDirectory() as tmp:
            html, out = self._setup(tmp)
            with mock.patch.object(pdf, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(
                    pdf.subprocess,
                    "run",
                    return_value=_completed(returncode=1, stderr=long_line + "\n"),
                ):
                    result = html_to_pdf(html, out)

            self.assertEqual(len(result.error), pdf.MAX_ERROR_LEN)


class PdfResultTests(unittest.TestCase):
    def test_defaults(self) -> None:
        result = PdfResult(True, "/tmp/x.pdf")
        self.assertTrue(result.ok)
        self.assertEqual(result.path, "/tmp/x.pdf")
        self.assertIsNone(result.error)

    def test_failure_shape(self) -> None:
        result = PdfResult(False, None, "nope")
        self.assertFalse(result.ok)
        self.assertIsNone(result.path)
        self.assertEqual(result.error, "nope")


if __name__ == "__main__":
    unittest.main()
