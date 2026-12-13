"""Headless Chrome/Chromium wrapper using only the standard library.

Some targets only show their real content after JavaScript runs. A plain HTTP
GET sees the empty shell. This module finds an installed Chrome or Chromium,
runs it in headless mode with ``--dump-dom``, and returns the rendered HTML.

Everything goes through :func:`fetch`. It takes a timeout and turns browser
failures into a :class:`BrowserResult` with ``error`` set, instead of raising.
The one exception is a missing browser: :func:`find_browser` raises
:class:`BrowserNotFound` with a clear fix.

Override detection with ``BREAKPOINT_BROWSER=/path/to/chrome``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

BROWSER_ENV = "BREAKPOINT_BROWSER"

# Checked in order. First executable wins.
MACOS_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
)

LINUX_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    "/opt/google/chrome/chrome",
)

# Last resort: look up a command on PATH.
PATH_NAMES = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
)

SUCCESS_STATUS = 200
MAX_ERROR_LEN = 300


class BrowserNotFound(RuntimeError):
    """No Chrome or Chromium could be found on this machine."""


@dataclass
class BrowserResult:
    """Outcome of one headless browser fetch.

    ``status`` is best effort. Chrome's ``--dump-dom`` does not report the
    HTTP status, so it is 200 when a DOM was rendered and ``None`` otherwise.
    """

    url: str
    status: int | None
    html: str
    screenshot_path: str | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.html)


def _is_executable(path: str) -> bool:
    return Path(path).is_file() and os.access(path, os.X_OK)


def find_browser() -> str:
    """Return the path to a Chrome/Chromium binary.

    ``BREAKPOINT_BROWSER`` wins if it points at an executable. Otherwise the
    known macOS and Linux paths are checked, then the names on PATH.

    Raises:
        BrowserNotFound: if no usable browser is found.
    """
    override = os.environ.get(BROWSER_ENV)
    if override:
        if _is_executable(override):
            return override
        raise BrowserNotFound(
            f"{BROWSER_ENV} points at {override!r}, but that is not an "
            "executable file."
        )

    for candidate in MACOS_CANDIDATES + LINUX_CANDIDATES:
        if _is_executable(candidate):
            return candidate

    for name in PATH_NAMES:
        found = shutil.which(name)
        if found:
            return found

    raise BrowserNotFound(
        "No Chrome or Chromium found. Install Google Chrome, or set "
        f"{BROWSER_ENV} to the browser binary path."
    )


def build_command(
    browser: str,
    url: str,
    screenshot_path: str | None = None,
    user_data_dir: str | None = None,
) -> list[str]:
    """Build the headless Chrome argument list. The URL is always last."""
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--hide-scrollbars",
    ]
    if user_data_dir:
        cmd.append(f"--user-data-dir={user_data_dir}")
    cmd.append("--dump-dom")
    if screenshot_path:
        cmd.append(f"--screenshot={screenshot_path}")
    cmd.append(url)
    return cmd


def _extract_dom(stdout: str | None) -> str:
    """Return the HTML document from Chrome stdout.

    Chrome occasionally prints warnings before the DOM. Slice from the first
    doctype or ``<html`` tag so callers get a clean document.
    """
    text = (stdout or "").strip()
    if not text:
        return ""
    lowered = text.lower()
    start = lowered.find("<!doctype")
    if start == -1:
        start = lowered.find("<html")
    if start > 0:
        text = text[start:]
    return text.strip()


def _last_error(stderr: str | None) -> str | None:
    if not stderr:
        return None
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    if not lines:
        return None
    return lines[-1][:MAX_ERROR_LEN]


def fetch(
    url: str,
    timeout: float = 30.0,
    screenshot: bool = False,
    screenshot_dir: str | os.PathLike[str] | None = None,
) -> BrowserResult:
    """Render ``url`` in headless Chrome and return its DOM.

    Args:
        url: An http or https URL.
        timeout: Seconds before the browser is killed.
        screenshot: Also save a PNG of the page.
        screenshot_dir: Where to write the PNG. A new temp directory is used
            when omitted.

    Returns:
        BrowserResult. Failures set ``error`` and leave ``html`` empty.

    Raises:
        BrowserNotFound: if no browser is installed.
        ValueError: if the URL is not http or https.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Browser fetch needs an http or https URL, got {url!r}")

    browser = find_browser()

    shot_path: str | None = None
    if screenshot:
        if screenshot_dir is not None:
            base = Path(screenshot_dir)
            base.mkdir(parents=True, exist_ok=True)
        else:
            base = Path(tempfile.mkdtemp(prefix="breakpoint-shot-"))
        shot_path = str(base / "screenshot.png")

    with tempfile.TemporaryDirectory(prefix="breakpoint-browser-") as profile:
        cmd = build_command(browser, url, shot_path, profile)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return BrowserResult(
                url=url,
                status=None,
                html="",
                screenshot_path=None,
                error=f"browser timed out after {timeout} seconds",
            )
        except OSError as exc:
            return BrowserResult(
                url=url,
                status=None,
                html="",
                screenshot_path=None,
                error=f"could not run browser: {exc}",
            )

    html = _extract_dom(proc.stdout)
    saved_shot = shot_path if shot_path and Path(shot_path).is_file() else None

    if proc.returncode != 0 and not html:
        error = _last_error(proc.stderr) or f"browser exited with code {proc.returncode}"
        return BrowserResult(url, None, "", saved_shot, error)

    if not html:
        return BrowserResult(url, None, "", saved_shot, "browser produced no HTML")

    return BrowserResult(url, SUCCESS_STATUS, html, saved_shot, None)


__all__ = [
    "BROWSER_ENV",
    "BrowserNotFound",
    "BrowserResult",
    "build_command",
    "fetch",
    "find_browser",
]
