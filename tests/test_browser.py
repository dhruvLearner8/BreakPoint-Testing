"""Tests for the headless browser wrapper.

No browser is needed. ``subprocess`` and executable checks are mocked.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm import browser  # noqa: E402
from swarm.browser import (  # noqa: E402
    BrowserNotFound,
    BrowserResult,
    build_command,
    fetch,
    find_browser,
)


def _completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def _no_override() -> mock._patch_dict:
    return mock.patch.dict(os.environ, {"BREAKPOINT_BROWSER": ""})


class FindBrowserTests(unittest.TestCase):
    def test_env_override_wins(self) -> None:
        with mock.patch.dict(os.environ, {"BREAKPOINT_BROWSER": "/custom/chrome"}):
            with mock.patch.object(
                browser, "_is_executable", side_effect=lambda p: p == "/custom/chrome"
            ):
                self.assertEqual(find_browser(), "/custom/chrome")

    def test_env_override_missing_raises(self) -> None:
        with mock.patch.dict(os.environ, {"BREAKPOINT_BROWSER": "/missing/chrome"}):
            with mock.patch.object(browser, "_is_executable", return_value=False):
                with self.assertRaises(BrowserNotFound) as ctx:
                    find_browser()
        self.assertIn("BREAKPOINT_BROWSER", str(ctx.exception))

    def test_macos_candidate_detected(self) -> None:
        chrome = browser.MACOS_CANDIDATES[0]
        with _no_override():
            with mock.patch.object(
                browser, "_is_executable", side_effect=lambda p: p == chrome
            ):
                self.assertEqual(find_browser(), chrome)

    def test_linux_candidate_detected(self) -> None:
        chromium = browser.LINUX_CANDIDATES[2]
        with _no_override():
            with mock.patch.object(
                browser, "_is_executable", side_effect=lambda p: p == chromium
            ):
                self.assertEqual(find_browser(), chromium)

    def test_path_lookup_detected(self) -> None:
        with _no_override():
            with mock.patch.object(browser, "_is_executable", return_value=False):
                with mock.patch.object(
                    browser.shutil,
                    "which",
                    side_effect=lambda name: "/usr/local/bin/chromium"
                    if name == "chromium"
                    else None,
                ):
                    self.assertEqual(find_browser(), "/usr/local/bin/chromium")

    def test_no_browser_raises_clear_error(self) -> None:
        with _no_override():
            with mock.patch.object(browser, "_is_executable", return_value=False):
                with mock.patch.object(browser.shutil, "which", return_value=None):
                    with self.assertRaises(BrowserNotFound) as ctx:
                        find_browser()
        self.assertIn("No Chrome or Chromium", str(ctx.exception))
        self.assertIn("BREAKPOINT_BROWSER", str(ctx.exception))


class BuildCommandTests(unittest.TestCase):
    def test_headless_dump_dom_flags_and_url_last(self) -> None:
        cmd = build_command("/x/chrome", "https://example.com")
        self.assertEqual(cmd[0], "/x/chrome")
        self.assertIn("--headless=new", cmd)
        self.assertIn("--dump-dom", cmd)
        self.assertEqual(cmd[-1], "https://example.com")
        self.assertFalse(any(arg.startswith("--screenshot") for arg in cmd))

    def test_screenshot_and_profile_flags(self) -> None:
        cmd = build_command(
            "/x/chrome",
            "https://example.com",
            screenshot_path="/tmp/shot.png",
            user_data_dir="/tmp/profile",
        )
        self.assertIn("--screenshot=/tmp/shot.png", cmd)
        self.assertIn("--user-data-dir=/tmp/profile", cmd)
        self.assertEqual(cmd[-1], "https://example.com")


class FetchTests(unittest.TestCase):
    def test_success_returns_dom_and_status(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess,
                "run",
                return_value=_completed(stdout="<html><body>hi</body></html>\n"),
            ) as run:
                result = fetch("https://example.com", timeout=7)

        self.assertIsInstance(result, BrowserResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.html, "<html><body>hi</body></html>")
        self.assertIsNone(result.error)
        self.assertIsNone(result.screenshot_path)
        kwargs = run.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 7)
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])

    def test_timeout_is_reported_not_raised(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["chrome"], 5),
            ):
                result = fetch("https://example.com", timeout=5)

        self.assertEqual(result.html, "")
        self.assertIsNone(result.status)
        self.assertIn("timed out after 5", result.error)
        self.assertFalse(result.ok)

    def test_leading_noise_is_stripped(self) -> None:
        stdout = "WARNING: something\n<!DOCTYPE html><html>ok</html>\n"
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess, "run", return_value=_completed(stdout=stdout)
            ):
                result = fetch("https://example.com")

        self.assertTrue(result.html.startswith("<!DOCTYPE html>"))
        self.assertTrue(result.html.endswith("</html>"))

    def test_nonzero_exit_reports_last_stderr_line(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess,
                "run",
                return_value=_completed(
                    returncode=1, stderr="ERROR: bad flag\nfinal line\n"
                ),
            ):
                result = fetch("https://example.com")

        self.assertEqual(result.error, "final line")
        self.assertIsNone(result.status)
        self.assertEqual(result.html, "")

    def test_nonzero_exit_without_stderr_has_fallback(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess, "run", return_value=_completed(returncode=2)
            ):
                result = fetch("https://example.com")

        self.assertIn("exited with code 2", result.error)

    def test_empty_output_is_an_error(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess, "run", return_value=_completed(stdout="   \n")
            ):
                result = fetch("https://example.com")

        self.assertEqual(result.html, "")
        self.assertEqual(result.error, "browser produced no HTML")

    def test_screenshot_path_is_returned_when_written(self) -> None:
        def fake_run(cmd, **kwargs):
            for arg in cmd:
                if arg.startswith("--screenshot="):
                    Path(arg.split("=", 1)[1]).write_text("png", encoding="utf-8")
            return _completed(stdout="<html>shot</html>")

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
                with mock.patch.object(browser.subprocess, "run", side_effect=fake_run):
                    result = fetch(
                        "https://example.com", screenshot=True, screenshot_dir=tmp
                    )
            expected = str(Path(tmp) / "screenshot.png")
            self.assertEqual(result.screenshot_path, expected)
            self.assertTrue(Path(expected).is_file())

    def test_screenshot_not_requested_has_no_path(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess,
                "run",
                return_value=_completed(stdout="<html>ok</html>"),
            ) as run:
                result = fetch("https://example.com")

        cmd = run.call_args.args[0]
        self.assertFalse(any(arg.startswith("--screenshot") for arg in cmd))
        self.assertIsNone(result.screenshot_path)

    def test_os_error_is_reported(self) -> None:
        with mock.patch.object(browser, "find_browser", return_value="/x/chrome"):
            with mock.patch.object(
                browser.subprocess, "run", side_effect=OSError("boom")
            ):
                result = fetch("https://example.com")

        self.assertIn("could not run browser", result.error)
        self.assertIn("boom", result.error)

    def test_missing_browser_propagates(self) -> None:
        with mock.patch.object(
            browser, "find_browser", side_effect=BrowserNotFound("none")
        ):
            with self.assertRaises(BrowserNotFound):
                fetch("https://example.com")

    def test_bad_url_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            fetch("ftp://example.com")
        with self.assertRaises(ValueError):
            fetch("not-a-url")

    def test_result_ok_property(self) -> None:
        self.assertTrue(BrowserResult("u", 200, "<html></html>").ok)
        self.assertFalse(BrowserResult("u", None, "", error="x").ok)


if __name__ == "__main__":
    unittest.main()
