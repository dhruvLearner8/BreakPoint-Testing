"""HTML to PDF with headless Chrome/Chromium, standard library only.

The report is written as HTML first. This module turns that file into a PDF a
client can open, print or email. It reuses the browser lookup in
:mod:`swarm.browser`, so ``BREAKPOINT_BROWSER`` works here too.

Chrome is run with ``--headless=new --print-to-pdf=...`` on a ``file://`` URL.
Failures come back as a :class:`PdfResult` with ``error`` set, instead of
raising. A missing browser is the one case that gets a clear, dedicated error.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from .browser import BrowserNotFound, find_browser

MAX_ERROR_LEN = 300


@dataclass
class PdfResult:
    """Outcome of one HTML to PDF conversion."""

    ok: bool
    path: str | None
    error: str | None = None


def build_command(browser: str, html_url: str, pdf_path: str) -> list[str]:
    """Build the headless Chrome argument list. The URL is always last."""
    return [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        f"--print-to-pdf={pdf_path}",
        html_url,
    ]


def _last_error(stderr: str | None) -> str | None:
    if not stderr:
        return None
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    if not lines:
        return None
    return lines[-1][:MAX_ERROR_LEN]


def html_to_pdf(
    html_path: str | Path,
    pdf_path: str | Path,
    timeout: float = 60,
) -> PdfResult:
    """Render a local HTML file to PDF.

    Args:
        html_path: The HTML file to print. Must already exist.
        pdf_path: Where to write the PDF. Parent folders are created.
        timeout: Seconds before the browser is killed.

    Returns:
        PdfResult. Success has ``ok`` true and the PDF path. Failure has
        ``ok`` false and a readable ``error``. This never raises for a normal
        browser or filesystem problem.
    """
    source = Path(html_path).expanduser().resolve()
    if not source.is_file():
        return PdfResult(False, None, f"HTML file not found: {source}")

    out = Path(pdf_path).expanduser().resolve()

    try:
        browser = find_browser()
    except BrowserNotFound as exc:
        return PdfResult(False, None, str(exc))

    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return PdfResult(False, None, f"could not create output folder: {exc}")

    cmd = build_command(browser, source.as_uri(), str(out))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return PdfResult(False, None, f"browser timed out after {timeout} seconds")
    except OSError as exc:
        return PdfResult(False, None, f"could not run browser: {exc}")

    if proc.returncode != 0:
        error = _last_error(proc.stderr) or f"browser exited with code {proc.returncode}"
        return PdfResult(False, None, error)

    if not out.is_file() or out.stat().st_size == 0:
        error = _last_error(proc.stderr) or "browser produced no PDF"
        return PdfResult(False, None, error)

    return PdfResult(True, str(out), None)


__all__ = ["PdfResult", "build_command", "html_to_pdf"]
