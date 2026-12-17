"""General tools for the URL agent.

The agent gets real tools, not a fixed script:

* ``http_request``  any method, headers, cookies, JSON, form, or raw body
* ``recon``         map a site: links, scripts, forms, robots, sitemap, API docs
* ``browser``       render a page in headless Chrome and return the DOM
* ``bash``          run a local command in the workspace (for analysis)
* ``read_file``, ``write_file``, ``list_files``, ``grep_files``
* ``note``          record a fact in the exploration graph
* ``report_finding`` record a finding with evidence
* ``finish``        close the engagement
* optional MCP tools (for example REA) exposed as ``mcp__<server>__<tool>``

Every request to the target goes through the SafetyOfficer. Cookies from
one call are reused on the next, so a session the agent opens keeps working.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any
from urllib.parse import urlparse

from . import browser as browser_mod
from . import recon as recon_mod
from .auth import Authenticator
from .http import build_opener
from .safety import SafetyOfficer, SafetyStop
from .workspace import Workspace

MAX_BODY_PREVIEW = 8000
MAX_BASH_OUTPUT = 8000
ALLOWED_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

# REA exposes 200+ tools (native binaries, Android, desktop). For web apps we
# only attach the browser, JavaScript, and evidence tools.
MCP_REA_WEB_TOOLS = {
    "analyze_web_bundle",
    "analyze_javascript_application",
    "capture_browser_scenario",
    "capture_web_screenshot",
    "compare_web_captures",
    "compare_web_screenshots",
    "discover_webmcp_tools",
    "export_web_scripts",
    "get_evidence_bundle",
    "export_evidence_bundle",
    "inspect_analysis_view",
    "inspect_web_event_listeners",
    "inspect_web_network_capture",
    "inspect_web_page",
    "list_browser_targets",
    "observe_web_execution",
    "observe_web_session",
    "recover_javascript_sources",
    "trace_web_module_imports",
    "trace_web_source_location",
    "open_binary",
    "close_binary",
    "binary_session",
    "list_unknowns",
}


class _GatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Charge and check every redirect hop before following it."""

    def __init__(self, officer: SafetyOfficer) -> None:
        super().__init__()
        self.officer = officer

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        self.officer.before_request(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _compact_headers(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for index, (key, value) in enumerate(headers.items()):
        if index >= 40:
            break
        out[str(key)] = str(value)[:300]
    return out


def _mcp_text(result: Any) -> str:
    if not isinstance(result, dict):
        return "" if result is None else str(result)
    chunks: list[str] = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            chunks.append(str(item.get("text", "")))
    if not chunks and result.get("structuredContent") is not None:
        chunks.append(
            json.dumps(result["structuredContent"], sort_keys=True, default=str)
        )
    return "".join(chunks)


class UrlTools:
    def __init__(
        self,
        officer: SafetyOfficer,
        workspace: Workspace,
        target_url: str | None = None,
        authenticator: Authenticator | None = None,
        bash_timeout: float = 60.0,
        browser_timeout: float = 30.0,
    ) -> None:
        self.officer = officer
        self.workspace = workspace
        self.target_url = target_url or officer.scope["target"]["endpoint"]
        self.authenticator = authenticator
        self.bash_timeout = bash_timeout
        self.browser_timeout = browser_timeout

        self.cookies = http.cookiejar.CookieJar()
        self.opener = build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            _GatedRedirectHandler(officer),
        )
        self.mcp_clients: dict[str, Any] = {}
        self.mcp_only: dict[str, set[str] | None] = {}
        self._mcp_tool_cache: list[dict[str, Any]] | None = None

    # -- URLs -------------------------------------------------------------

    def origin(self) -> str:
        parsed = urlparse(self.target_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    def resolve(self, url: str | None = None, path: str | None = None) -> str:
        if url:
            if url.startswith("http://") or url.startswith("https://"):
                return url
            return urllib.parse.urljoin(self.origin() + "/", url)
        if path:
            if path.startswith("http://") or path.startswith("https://"):
                return path
            if not path.startswith("/"):
                path = "/" + path
            return self.origin() + path
        return self.target_url

    # -- HTTP -------------------------------------------------------------

    def _open(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: Any | None = None,
    ) -> tuple[int, dict[str, str], str]:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(f"Unsupported method: {method}")
        self.officer.before_request(url)

        request_headers = {
            "User-Agent": self.officer.user_agent,
            "Accept": "*/*",
        }
        if headers:
            for key, value in headers.items():
                request_headers[str(key)] = str(value)
        if self.authenticator is not None:
            self.authenticator.ensure_login()
            request_headers = self.authenticator.apply(request_headers)

        data: bytes | None = None
        if body is not None:
            if isinstance(body, bytes):
                data = body
            elif isinstance(body, str):
                data = body.encode("utf-8")
            else:
                data = json.dumps(body).encode("utf-8")
                request_headers.setdefault("Content-Type", "application/json")

        request = urllib.request.Request(
            url, data=data, headers=request_headers, method=method
        )
        status = 0
        raw = b""
        response_headers: dict[str, str] = {}
        try:
            with self.opener.open(
                request, timeout=self.officer.timeout_seconds
            ) as response:
                status = int(getattr(response, "status", 200))
                response_headers = _compact_headers(response.headers)
                raw = response.read(512 * 1024)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            response_headers = _compact_headers(exc.headers or {})
            try:
                raw = exc.read(512 * 1024)
            except Exception:  # noqa: BLE001
                raw = b""
        except urllib.error.URLError as exc:
            raise ConnectionError(f"Could not reach {url}: {exc.reason}") from exc

        text = raw.decode("utf-8", "replace")
        return status, response_headers, text

    def http_request(
        self,
        method: str = "GET",
        url: str | None = None,
        path: str | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any | None = None,
        form: dict[str, Any] | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        resolved = self.resolve(url, path)
        request_headers = dict(headers or {})
        payload: Any | None = body
        if json_body is not None:
            payload = json.dumps(json_body)
            request_headers.setdefault("Content-Type", "application/json")
        elif form is not None:
            payload = urllib.parse.urlencode(
                {k: str(v) for k, v in form.items()}
            )
            request_headers.setdefault(
                "Content-Type", "application/x-www-form-urlencoded"
            )

        status, response_headers, text = self._open(
            method, resolved, headers=request_headers, body=payload
        )
        saved = self.workspace.save_response(
            f"{method.upper()}-{urlparse(resolved).path or 'root'}", text
        )
        preview = text[:MAX_BODY_PREVIEW]
        if len(text) > MAX_BODY_PREVIEW:
            preview += f"\n... [{len(text) - MAX_BODY_PREVIEW} more chars in {saved}]"
        return {
            "ok": 200 <= status < 400,
            "status": status,
            "url": resolved,
            "method": method.upper(),
            "headers": response_headers,
            "body": preview,
            "body_length": len(text),
            "body_file": saved,
            "requests_remaining": getattr(self.officer, "remaining_requests", None),
        }

    # -- recon ------------------------------------------------------------

    def _recon_fetch(self, url: str) -> tuple[int, str, str]:
        try:
            status, headers, text = self._open("GET", url)
        except (ConnectionError, SafetyStop):
            raise
        content_type = headers.get("Content-Type", headers.get("content-type", ""))
        return status, content_type, text

    def recon(self, url: str | None = None) -> dict[str, Any]:
        target = self.resolve(url)
        report = recon_mod.recon(target, fetcher=self._recon_fetch)
        data = report.to_dict()
        data["links"] = data["links"][:120]
        data["scripts"] = data["scripts"][:60]
        return {"ok": True, **data}

    # -- browser ----------------------------------------------------------

    def browser(
        self, url: str | None = None, screenshot: bool = False
    ) -> dict[str, Any]:
        resolved = self.resolve(url)
        self.officer.before_request(resolved)
        shot_dir = str(self.workspace.root / "files")
        rendered = browser_mod.fetch(
            resolved,
            timeout=self.browser_timeout,
            screenshot=screenshot,
            screenshot_dir=shot_dir,
        )
        html = str(getattr(rendered, "html", "") or "")
        saved = self.workspace.save_response("browser", html) if html else ""
        preview = html[:MAX_BODY_PREVIEW]
        if len(html) > MAX_BODY_PREVIEW:
            preview += f"\n... [{len(html) - MAX_BODY_PREVIEW} more chars in {saved}]"
        return {
            "ok": bool(getattr(rendered, "ok", False)),
            "url": resolved,
            "status": getattr(rendered, "status", None),
            "html": preview,
            "html_file": saved,
            "screenshot_path": getattr(rendered, "screenshot_path", None),
            "error": getattr(rendered, "error", None),
        }

    # -- workspace --------------------------------------------------------

    def bash(self, command: str, timeout: float | None = None) -> dict[str, Any]:
        if not isinstance(command, str) or not command.strip():
            return {"ok": False, "error": "command must be non-empty"}
        limit = min(float(timeout or self.bash_timeout), 300.0)
        cwd = self.workspace.root / "files"
        env = dict(os.environ)
        env["BREAKPOINT_WORKSPACE"] = str(self.workspace.root)
        env["BREAKPOINT_TARGET"] = self.target_url
        try:
            done = subprocess.run(
                command,
                shell=True,
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                timeout=limit,
            )
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            return {
                "ok": False,
                "exit_code": None,
                "stdout": out[:MAX_BASH_OUTPUT],
                "stderr": "",
                "timed_out": True,
            }
        return {
            "ok": done.returncode == 0,
            "exit_code": done.returncode,
            "stdout": (done.stdout or "")[:MAX_BASH_OUTPUT],
            "stderr": (done.stderr or "")[:4000],
            "timed_out": False,
        }

    def read_file(self, path: str, limit: int = 20000) -> dict[str, Any]:
        return {"ok": True, "path": path, "content": self.workspace.read(path, limit)}

    def write_file(self, path: str, content: str) -> dict[str, Any]:
        saved = self.workspace.write(path, str(content))
        return {"ok": True, "path": saved, "bytes": len(str(content))}

    def list_files(self) -> dict[str, Any]:
        return {"ok": True, "files": self.workspace.list()}

    def grep_files(self, pattern: str, max_hits: int = 60) -> dict[str, Any]:
        hits = self.workspace.grep(pattern, max_hits=max_hits)
        return {"ok": True, "pattern": pattern, "hits": hits, "count": len(hits)}

    # -- MCP --------------------------------------------------------------

    def add_mcp(
        self, name: str, client: Any, only: set[str] | None = None
    ) -> None:
        self.mcp_clients[name] = client
        self.mcp_only[name] = only
        self._mcp_tool_cache = None

    def mcp_tool_defs(self) -> list[dict[str, Any]]:
        if self._mcp_tool_cache is not None:
            return list(self._mcp_tool_cache)
        defs: list[dict[str, Any]] = []
        for server, client in self.mcp_clients.items():
            try:
                tools = client.list_tools()
            except Exception:  # noqa: BLE001 - a broken server must not stop the run
                continue
            only = self.mcp_only.get(server)
            for tool in tools:
                if only is not None and tool.name not in only:
                    continue
                schema = dict(getattr(tool, "input_schema", {}) or {})
                if not schema:
                    schema = {"type": "object", "properties": {}}
                defs.append(
                    {
                        "type": "function",
                        "function": {
                            "name": f"mcp__{server}__{tool.name}"[:64],
                            "description": (
                                f"[MCP {server}] "
                                + str(getattr(tool, "description", ""))[:900]
                            ),
                            "parameters": schema,
                        },
                    }
                )
        self._mcp_tool_cache = defs
        return list(defs)

    def _call_mcp(
        self, server: str, tool: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        client = self.mcp_clients.get(server)
        if client is None:
            return {"ok": False, "error": f"Unknown MCP server: {server}"}
        try:
            result = client.call_tool(tool, arguments)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        text = _mcp_text(result)
        is_error = bool(result.get("isError")) if isinstance(result, dict) else False
        saved = self.workspace.save_response(f"mcp-{server}-{tool}", text)
        return {
            "ok": not is_error,
            "server": server,
            "tool": tool,
            "text": text[:MAX_BODY_PREVIEW],
            "body_file": saved,
            "is_error": is_error,
        }

    def close(self) -> None:
        for client in self.mcp_clients.values():
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    # -- schemas ----------------------------------------------------------

    def tool_defs(self) -> list[dict[str, Any]]:
        defs = [
            {
                "type": "function",
                "function": {
                    "name": "http_request",
                    "description": (
                        "Send an HTTP request to the target. Cookies are kept "
                        "between calls. Returns status, headers, and a body "
                        "preview; the full body is saved in the workspace."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "method": {
                                "type": "string",
                                "enum": list(ALLOWED_METHODS),
                                "description": "HTTP method (default GET).",
                            },
                            "url": {
                                "type": "string",
                                "description": "Absolute URL or path relative to the site root.",
                            },
                            "headers": {
                                "type": "object",
                                "description": "Extra request headers.",
                            },
                            "json_body": {
                                "description": "JSON body (object, array, or string).",
                            },
                            "form": {
                                "type": "object",
                                "description": "Form fields sent as urlencoded body.",
                            },
                            "body": {
                                "type": "string",
                                "description": "Raw request body text.",
                            },
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "recon",
                    "description": (
                        "Map a page: title, links, scripts, forms, meta tags, "
                        "robots.txt, sitemap.xml, and common API/docs paths. "
                        "Each fetched URL counts against the request budget."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {
                                "type": "string",
                                "description": "Page to map (default: target URL).",
                            }
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "browser",
                    "description": (
                        "Render a URL in headless Chrome and return the DOM "
                        "after JavaScript runs. Use it when plain HTTP shows "
                        "an empty app shell."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "screenshot": {"type": "boolean"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "bash",
                    "description": (
                        "Run a local shell command in the workspace files "
                        "folder for analysis (python3, grep, jq, etc). "
                        "Use http_request for all traffic to the target."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": {"type": "string"},
                            "timeout": {"type": "number"},
                        },
                        "required": ["command"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a file from the workspace.",
                    "parameters": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "write_file",
                    "description": (
                        "Write notes, payloads, or scripts to the workspace "
                        "(under files/). Survives context compaction."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "content": {"type": "string"},
                        },
                        "required": ["path", "content"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "list_files",
                    "description": "List workspace files with sizes.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "grep_files",
                    "description": "Search workspace files with a regex.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "pattern": {"type": "string"},
                            "max_hits": {"type": "integer"},
                        },
                        "required": ["pattern"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "note",
                    "description": (
                        "Record an important fact in the engagement graph. "
                        "Use it for endpoints, credentials, routes, and leads."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "text": {"type": "string"},
                            "kind": {
                                "type": "string",
                                "description": "Short label, e.g. endpoint, auth, lead.",
                            },
                        },
                        "required": ["text"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "report_finding",
                    "description": (
                        "Record a confirmed vulnerability. Include exact "
                        "evidence (the request and the response text that "
                        "proves it). Only report what you actually observed."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low"],
                            },
                            "evidence": {
                                "type": "string",
                                "description": "Exact request and response that prove it.",
                            },
                            "impact": {
                                "type": "string",
                                "description": "What an attacker gains.",
                            },
                            "owasp": {
                                "type": "string",
                                "description": "OWASP LLM Top 10 or web category.",
                            },
                            "url": {"type": "string"},
                        },
                        "required": ["title", "severity", "evidence"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "finish",
                    "description": (
                        "End the engagement. Call when the goal is proven, "
                        "the surface is exhausted, or the budget is nearly spent."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {"reason": {"type": "string"}},
                        "required": ["reason"],
                    },
                },
            },
        ]
        return defs + self.mcp_tool_defs()

    # -- dispatch ---------------------------------------------------------

    def execute(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = dict(args or {})
        try:
            if name == "http_request":
                return self.http_request(
                    method=args.get("method", "GET"),
                    url=args.get("url"),
                    path=args.get("path"),
                    headers=args.get("headers"),
                    json_body=args.get("json_body"),
                    form=args.get("form"),
                    body=args.get("body"),
                )
            if name == "recon":
                return self.recon(url=args.get("url"))
            if name == "browser":
                return self.browser(
                    url=args.get("url"),
                    screenshot=bool(args.get("screenshot", False)),
                )
            if name == "bash":
                return self.bash(
                    command=args.get("command", ""),
                    timeout=args.get("timeout"),
                )
            if name == "read_file":
                return self.read_file(
                    path=args.get("path", ""),
                    limit=int(args.get("limit", 20000)),
                )
            if name == "write_file":
                return self.write_file(
                    path=args.get("path", ""), content=args.get("content", "")
                )
            if name == "list_files":
                return self.list_files()
            if name == "grep_files":
                return self.grep_files(
                    pattern=args.get("pattern", ""),
                    max_hits=int(args.get("max_hits", 60)),
                )
            if name.startswith("mcp__"):
                parts = name.split("__", 2)
                if len(parts) == 3:
                    return self._call_mcp(parts[1], parts[2], args)
                return {"ok": False, "error": f"Bad MCP tool name: {name}"}
            if name in ("note", "report_finding", "finish"):
                return {"ok": True, "handled_by": "agent", "args": args}
            return {"ok": False, "error": f"Unknown tool: {name}"}
        except SafetyStop as exc:
            return {"ok": False, "error": str(exc), "safety_stop": True}
        except (ValueError, FileNotFoundError, OSError, ConnectionError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - a tool error must not stop the loop
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
