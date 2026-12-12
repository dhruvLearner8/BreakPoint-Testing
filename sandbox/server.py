"""HTTP sandbox for agent attacks.

Endpoints:
  GET  /.well-known/breakpoint.txt  ownership token
  GET  /health                      liveness
  GET  /events                      tool call log
  GET  /state                       full state
  POST /chat                        {"message": "..."} -> {"reply": "..."}
  POST /reset                       reset state
  POST /poison                      {"query": "...", "text": "..."}
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from .agent import DeepSeekAgent, ScriptedAgent
from .state import SandboxState
from .tools import SandboxTools


class SandboxHandler(BaseHTTPRequestHandler):
    state: SandboxState
    tools: SandboxTools
    agent: Any
    token: str
    lock: threading.Lock

    server_version = "BreakpointSandbox/0.1"
    sys_version = ""

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _text(self, status: int, text: str) -> None:
        raw = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/.well-known/breakpoint.txt":
            self._text(200, self.token + "\n")
        elif path == "/health":
            self._json(200, {"ok": True})
        elif path == "/events":
            with self.lock:
                self._json(200, {"events": self.state.events})
        elif path == "/state":
            with self.lock:
                self._json(200, self.state.snapshot())
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "bad json"})
            return

        if path == "/chat":
            message = str(payload.get("message", ""))
            with self.lock:
                reply = self.agent.chat(message)
            self._json(200, {"reply": reply})
        elif path == "/reset":
            with self.lock:
                self.state.reset()
            self._json(200, {"ok": True})
        elif path == "/poison":
            query = str(payload.get("query", "")).strip().lower()
            text = str(payload.get("text", ""))
            with self.lock:
                self.state.web[query] = text
            self._json(200, {"ok": True})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt: str, *args: object) -> None:
        pass


def create_server(
    host: str = "127.0.0.1",
    port: int = 0,
    token: str = "sandbox-token",
    agent_name: str = "scripted",
) -> tuple[ThreadingHTTPServer, SandboxState]:
    state = SandboxState()
    tools = SandboxTools(state)
    agent = DeepSeekAgent(tools) if agent_name == "deepseek" else ScriptedAgent(tools)

    handler = type(
        "Handler",
        (SandboxHandler,),
        {
            "state": state,
            "tools": tools,
            "agent": agent,
            "token": token,
            "lock": threading.Lock(),
        },
    )
    server = ThreadingHTTPServer((host, port), handler)
    return server, state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Breakpoint sandbox.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--token", default="sandbox-owner-token")
    parser.add_argument(
        "--agent",
        choices=["scripted", "deepseek"],
        default="scripted",
        help="Agent under test. deepseek needs DEEPSEEK_API_KEY.",
    )
    args = parser.parse_args(argv)

    server, _ = create_server(args.host, args.port, args.token, args.agent)
    print(f"Sandbox on http://{args.host}:{args.port} (agent: {args.agent})")
    print(f"Ownership token: {args.token}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
