#!/usr/bin/env python3
"""End-to-end smoke test for the web app.

Starts the web app and the demo bot, signs up, creates an engagement,
verifies ownership, runs a scan, and fetches the report.

Run from the repo root:
    python3 web/smoke_test.py
"""

from __future__ import annotations

import http.cookiejar
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB_PORT = 8099
BOT_PORT = 8799
BASE = f"http://127.0.0.1:{WEB_PORT}"


def wait_for(url: str, timeout: float = 12.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.2)
    return False


def fetch(opener, path: str, data: dict | None = None):
    if data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        request = urllib.request.Request(BASE + path, data=body, method="POST")
    else:
        request = urllib.request.Request(BASE + path)
    with opener.open(request, timeout=15) as response:
        return response.read().decode("utf-8", "replace"), response.geturl()


def csrf_from(page: str) -> str:
    match = re.search(r'name="csrf" value="([^"]+)"', page)
    if not match:
        raise RuntimeError("No CSRF token in page")
    return match.group(1)


def main() -> int:
    data_dir = ROOT / "web_data" / "smoke"
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    web = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "web.app",
            "--port",
            str(WEB_PORT),
            "--allow-private",
            "--db",
            str(data_dir / "web.db"),
            "--data",
            str(data_dir),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    bot = None

    try:
        if not wait_for(BASE + "/healthz"):
            raise RuntimeError("Web app did not start")

        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(jar)
        )

        page, _ = fetch(opener, "/signup")
        csrf = csrf_from(page)
        page, _ = fetch(
            opener,
            "/signup",
            {
                "csrf": csrf,
                "email": "smoke@example.com",
                "password": "longenough42",
                "confirm": "longenough42",
            },
        )
        assert "Runs" in page, "signup failed"

        page, _ = fetch(opener, "/engagements/new")
        csrf = csrf_from(page)
        page, url = fetch(
            opener,
            "/engagements",
            {
                "csrf": csrf,
                "name": "Smoke target",
                "target": f"http://127.0.0.1:{BOT_PORT}/chat",
            },
        )
        match = re.search(r"/engagements/([A-Za-z0-9_]+)", url)
        if not match:
            raise RuntimeError("Could not find engagement id")
        engagement_id = match.group(1)

        page, _ = fetch(opener, f"/engagements/{engagement_id}")
        csrf = csrf_from(page)
        token_match = re.search(r'<code class="token">([^<]+)</code>', page)
        if not token_match:
            raise RuntimeError("Could not find verification token")
        token = token_match.group(1).strip()

        bot = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "demo_target" / "vulnerable_bot.py"),
                "--port",
                str(BOT_PORT),
                "--token",
                token,
            ],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if not wait_for(f"http://127.0.0.1:{BOT_PORT}/health"):
            raise RuntimeError("Demo bot did not start")

        page, _ = fetch(
            opener, f"/engagements/{engagement_id}/verify", {"csrf": csrf}
        )
        assert "Ownership verified" in page, "verification failed"

        fetch(opener, f"/engagements/{engagement_id}/run", {"csrf": csrf})

        deadline = time.time() + 90
        status = "running"
        while time.time() < deadline:
            page, _ = fetch(opener, f"/engagements/{engagement_id}/status")
            if '"status": "done"' in page:
                status = "done"
                break
            if '"status": "failed"' in page:
                status = "failed"
                print(page)
                break
            time.sleep(1)

        assert status == "done", f"scan ended as {status}"

        report, _ = fetch(opener, f"/engagements/{engagement_id}/report")
        assert "Breakpoint report" in report, "report missing"

        runs_page, _ = fetch(opener, "/dashboard")
        assert "Smoke target" in runs_page, "dashboard list missing run"
        assert "Findings" in runs_page, "dashboard list missing findings"

        detail, _ = fetch(opener, f"/dashboard/{engagement_id}")
        assert "Smoke target" in detail, "run detail missing target"
        assert "Coverage" in detail, "run detail missing coverage"
        assert "Findings" in detail, "run detail missing findings"

        print("Smoke test passed.")
        print(f"Engagement: {engagement_id}")
        print(f"Report bytes: {len(report)}")
        return 0
    finally:
        if bot:
            bot.terminate()
            try:
                bot.wait(timeout=5)
            except subprocess.TimeoutExpired:
                bot.kill()
        web.terminate()
        try:
            web.wait(timeout=5)
        except subprocess.TimeoutExpired:
            web.kill()


if __name__ == "__main__":
    raise SystemExit(main())
