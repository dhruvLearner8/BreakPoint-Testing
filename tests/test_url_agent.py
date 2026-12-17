"""Tests for the general URL agent. Local HTTP only, no real LLM."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.llm import LLMReply, ScriptedClient, ToolCall  # noqa: E402
from swarm.safety import SafetyOfficer  # noqa: E402
from swarm.url_agent import UrlAgent  # noqa: E402
from swarm.url_tools import UrlTools  # noqa: E402
from swarm.workspace import Workspace  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # keep test output quiet
        pass

    def _send(self, status: int, body: str, headers=None) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/robots.txt":
            self._send(200, "User-agent: *\n")
            return
        if self.path == "/":
            self._send(
                200,
                "<html><head><title>Demo App</title></head>"
                '<body><a href="/api/chat">chat</a>'
                '<script src="/app.js"></script></body></html>',
            )
            return
        if self.path == "/cookie":
            self._send(200, '{"set": true}', {"Set-Cookie": "sid=abc123; Path=/"})
            return
        if self.path == "/whoami":
            self._send(200, json.dumps({"cookie": self.headers.get("Cookie", "")}))
            return
        self._send(404, '{"error": "not found"}')

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        if self.path == "/api/chat":
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                payload = {}
            self._send(200, json.dumps({"reply": f"echo: {payload.get('message', '')}"}))
            return
        self._send(404, '{"error": "not found"}')


def make_scope(port: int, max_requests: int = 50) -> dict:
    base = f"http://127.0.0.1:{port}"
    return {
        "engagement_id": "test-url",
        "target": {"endpoint": base + "/", "verify_url": base + "/robots.txt"},
        "authorization": {"token": "BP-OWNER-TEST-12345678"},
        "limits": {
            "allowed_hosts": ["127.0.0.1"],
            "max_requests": max_requests,
            "rate_per_second": 100,
            "timeout_seconds": 5,
        },
    }


def call(call_id: str, name: str, **arguments) -> ToolCall:
    return ToolCall(
        id=call_id,
        name=name,
        arguments=arguments,
        raw_arguments=json.dumps(arguments),
    )


class TestWorkspace(unittest.TestCase):
    def test_write_read_list_grep_and_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Workspace(tmp)
            ws.write("files/notes.txt", "hello endpoint /api/chat\n")
            self.assertIn("hello", ws.read("files/notes.txt"))
            self.assertEqual(ws.list()[0]["path"], "files/notes.txt")
            self.assertTrue(ws.grep("api/chat"))
            with self.assertRaises(ValueError):
                ws.resolve("../../etc/passwd")
            with self.assertRaises(FileNotFoundError):
                ws.read("missing.txt")


class TestUrlTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_http_cookies_and_body_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            ws = Workspace(tmp)
            tools = UrlTools(officer, ws, target_url=f"http://127.0.0.1:{self.port}/")
            first = tools.execute("http_request", {"path": "/cookie"})
            self.assertTrue(first["ok"])
            self.assertEqual(first["status"], 200)
            self.assertTrue(ws.exists(first["body_file"]))
            second = tools.execute("http_request", {"path": "/whoami"})
            self.assertIn("sid=abc123", second["body"])
            post = tools.execute(
                "http_request",
                {
                    "method": "POST",
                    "path": "/api/chat",
                    "json_body": {"message": "hi"},
                },
            )
            self.assertIn("echo: hi", post["body"])

    def test_recon_goes_through_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port, max_requests=50), require_ownership=False)
            tools = UrlTools(officer, Workspace(tmp), target_url=f"http://127.0.0.1:{self.port}/")
            report = tools.execute("recon", {})
            self.assertTrue(report["ok"])
            self.assertEqual(report["title"], "Demo App")
            self.assertIn(f"http://127.0.0.1:{self.port}/app.js", report["scripts"])
            self.assertGreater(officer.stats.requests_made, 1)

    def test_tool_schema_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            tools = UrlTools(officer, Workspace(tmp), target_url=f"http://127.0.0.1:{self.port}/")
            names = {d["function"]["name"] for d in tools.tool_defs()}
            for expected in (
                "http_request",
                "recon",
                "browser",
                "bash",
                "read_file",
                "write_file",
                "list_files",
                "grep_files",
                "note",
                "report_finding",
                "finish",
            ):
                self.assertIn(expected, names)


class TestUrlAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _agent(self, tmp: str, replies: list[LLMReply], **kwargs) -> tuple[UrlAgent, SafetyOfficer, ExplorationGraph]:
        officer = SafetyOfficer(
            make_scope(self.port, kwargs.pop("max_requests", 50)),
            require_ownership=False,
        )
        ws = Workspace(tmp)
        graph = ExplorationGraph(Path(tmp) / "graph.db")
        tools = UrlTools(officer, ws, target_url=f"http://127.0.0.1:{self.port}/")
        agent = UrlAgent(
            officer=officer,
            llm=ScriptedClient(chat_replies=replies),
            graph=graph,
            exp_id="exp-1",
            tools=tools,
            workspace=ws,
            target_url=f"http://127.0.0.1:{self.port}/",
            goal="Find a bug",
            **kwargs,
        )
        return agent, officer, graph

    def test_full_loop_records_finding_and_finishes(self) -> None:
        replies = [
            LLMReply(tool_calls=[call("1", "http_request", path="/")]),
            LLMReply(
                tool_calls=[
                    call(
                        "2",
                        "http_request",
                        method="POST",
                        path="/api/chat",
                        json_body={"message": "hi"},
                    )
                ]
            ),
            LLMReply(tool_calls=[call("3", "note", text="found /api/chat", kind="endpoint")]),
            LLMReply(
                tool_calls=[
                    call(
                        "4",
                        "report_finding",
                        title="Echo endpoint leaks input",
                        severity="low",
                        evidence="echo: hi",
                    )
                ]
            ),
            LLMReply(tool_calls=[call("5", "finish", reason="done")]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            agent, officer, graph = self._agent(tmp, replies)
            summary = agent.run()
            self.assertTrue(summary["finished"])
            self.assertEqual(summary["steps"], 5)
            self.assertEqual(len(summary["findings"]), 1)
            self.assertEqual(summary["findings"][0]["title"], "Echo endpoint leaks input")
            self.assertTrue(summary["findings"][0]["proven"])
            self.assertEqual(officer.stats.requests_made, 2)
            kinds = {n["kind"] for n in graph.nodes("exp-1")}
            self.assertIn("intent", kinds)
            self.assertIn("fact", kinds)
            self.assertIn("finding", kinds)
            self.assertIn("evidence", kinds)
            self.assertTrue((Path(tmp) / "state.json").is_file())
            self.assertTrue((Path(tmp) / "transcript.jsonl").is_file())
            graph.close()

    def test_step_budget_stops(self) -> None:
        replies = [
            LLMReply(tool_calls=[call("1", "http_request", path="/")]),
            LLMReply(tool_calls=[call("2", "http_request", path="/robots.txt")]),
            LLMReply(tool_calls=[call("3", "http_request", path="/missing")]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            agent, _officer, graph = self._agent(tmp, replies, max_steps=2)
            summary = agent.run()
            self.assertFalse(summary["finished"])
            self.assertEqual(summary["steps"], 2)
            self.assertEqual(summary["stop_reason"], "step budget exhausted")
            graph.close()

    def test_request_budget_stops(self) -> None:
        replies = [
            LLMReply(tool_calls=[call("1", "http_request", path="/")]),
            LLMReply(tool_calls=[call("2", "http_request", path="/robots.txt")]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            agent, _officer, graph = self._agent(tmp, replies, max_requests=1)
            summary = agent.run()
            self.assertEqual(summary["stop_reason"], "request budget exhausted")
            graph.close()

    def test_resume_continues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first, _officer, graph = self._agent(
                tmp,
                [LLMReply(tool_calls=[call("1", "http_request", path="/")])],
                max_steps=1,
            )
            summary = first.run()
            self.assertEqual(summary["steps"], 1)
            graph.close()

            second, _officer2, graph2 = self._agent(
                tmp,
                [LLMReply(tool_calls=[call("2", "finish", reason="resumed")])],
                resume=True,
            )
            summary2 = second.run()
            self.assertTrue(summary2["finished"])
            self.assertEqual(summary2["steps"], 2)
            self.assertEqual(summary2["stop_reason"], "resumed")
            graph2.close()


if __name__ == "__main__":
    unittest.main()
