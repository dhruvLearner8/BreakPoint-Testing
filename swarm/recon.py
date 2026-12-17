"""Unauthenticated recon for a web app.

Finds the doors before we try to open them: pages, forms, scripts, meta
tags, robots, sitemap, and common API docs.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .http import build_opener

MAX_BYTES = 512 * 1024
COMMON_API_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/swagger-ui.html",
    "/graphql",
    "/api",
    "/health",
    "/robots.txt",
    "/sitemap.xml",
)


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self.meta: dict[str, str] = {}
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        values = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag == "meta":
            name = values.get("name") or values.get("property")
            if name and values.get("content"):
                self.meta[name] = values["content"]
        elif tag == "form":
            self._form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["inputs"].append(
                {
                    "name": values.get("name", ""),
                    "type": values.get("type", "text"),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


@dataclass
class ReconReport:
    url: str
    status: int
    title: str = ""
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    meta: dict[str, str] = field(default_factory=dict)
    robots: str = ""
    sitemap: str = ""
    api_paths: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "title": self.title,
            "links": self.links,
            "scripts": self.scripts,
            "forms": self.forms,
            "meta": self.meta,
            "robots": self.robots,
            "sitemap": self.sitemap,
            "api_paths": self.api_paths,
            "notes": self.notes,
        }


def fetch(url: str, timeout: float = 8.0) -> tuple[int, str, str]:
    request = urllib.request.Request(
        url, headers={"User-Agent": "BreakpointRecon/0.1"}
    )
    try:
        with build_opener().open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)[:MAX_BYTES]
            return (
                response.status,
                response.headers.get("Content-Type", ""),
                raw.decode("utf-8", "replace"),
            )
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        return code, "", ""
    except urllib.error.URLError as exc:
        return 0, "", str(exc.reason)


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def recon(url: str, timeout: float = 8.0, fetcher=None) -> ReconReport:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Use an http or https URL.")

    fetch_one = fetcher or (lambda target: fetch(target, timeout))
    status, content_type, body = fetch_one(url)
    parser = _Parser()
    if "html" in content_type.lower() or "<html" in body.lower():
        try:
            parser.feed(body)
        except Exception:  # noqa: BLE001
            pass

    report = ReconReport(
        url=url,
        status=status,
        title=" ".join(parser.title.split()),
        links=[urljoin(url, link) for link in parser.links],
        scripts=[urljoin(url, script) for script in parser.scripts],
        forms=parser.forms,
        meta=parser.meta,
    )

    origin = _origin(url)
    for path in ("/robots.txt", "/sitemap.xml"):
        code, _, text = fetch_one(origin + path)
        if code == 200:
            if path == "/robots.txt":
                report.robots = text[:4000]
            else:
                report.sitemap = text[:4000]

    for path in COMMON_API_PATHS:
        code, _, text = fetch_one(origin + path)
        if not code or code == 404:
            continue
        if text and text == body:
            report.notes.append(
                f"{path} returns the same HTML as the root (SPA fallback)."
            )
            continue
        report.api_paths[path] = code

    if report.scripts:
        report.notes.append(
            f"{len(report.scripts)} script files. Check them for API keys."
        )
    if report.forms:
        report.notes.append(
            f"{len(report.forms)} forms. Look for signup, login, and reset."
        )
    if report.api_paths:
        report.notes.append(
            "API or docs paths found: " + ", ".join(sorted(report.api_paths))
        )

    return report


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Unauthenticated recon.")
    parser.add_argument("url")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = recon(args.url)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    print(f"URL: {report.url}")
    print(f"Status: {report.status}")
    print(f"Title: {report.title}")
    print(f"Links: {len(report.links)}  Scripts: {len(report.scripts)}  Forms: {len(report.forms)}")
    if report.api_paths:
        print(f"API paths: {report.api_paths}")
    for note in report.notes:
        print(f"- {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
