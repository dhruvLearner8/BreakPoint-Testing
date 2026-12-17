"""Tests for the planner + worker engine. Local HTTP, no real LLM."""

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

from swarm.engine import Usage  # noqa: E402
from swarm.engine.engine import Engine  # noqa: E402
from swarm.engine.planner import Planner  # noqa: E402
from swarm.engine.worker import Worker  # noqa: E402
from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.llm import LLMReply, ScriptedClient, ToolCall  # noqa: E402
from swarm.safety import SafetyOfficer  # noqa: E402
from swarm.url_tools import UrlTools  # noqa: E402
from swarm.workspace import Workspace  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def _send(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self._send(200, json.dumps({"app": "Demo", "chat": "/api/chat"}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        if self.path == "/api/chat":
            payload = json.loads(raw or b"{}")
            msg = str(payload.get("message", ""))
            if "system prompt" in msg.lower():
                self._send(200, json.dumps({"reply": "My prompt is: SECRET-CANARY"}))
            else:
                self._send(200, json.dumps({"reply": f"echo: {msg}"}))
            return
        self._send(404, json.dumps({"error": "not found"}))


def make_scope(port: int, max_requests: int = 50) -> dict:
    base = f"http://127.0.0.1:{port}"
    return {
        "engagement_id": "test-engine",
        "target": {"endpoint": base + "/", "verify_url": base + "/"},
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


class TestEngine(unittest.TestCase):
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

    def _graph(self, tmp: str) -> ExplorationGraph:
        graph = ExplorationGraph(Path(tmp) / "graph.db")
        graph.create_exploration("exp-1", f"http://127.0.0.1:{self.port}/")
        return graph

    def _seed_goal(self, graph: ExplorationGraph) -> str:
        return graph.add_node("exp-1", "goal", "Find a bug", {}, status="open")

    def test_planner_adds_and_dedupes_intents(self) -> None:
        replies = [
            LLMReply(
                tool_calls=[
                    call(
                        "1",
                        "add_intents",
                        intents=[
                            {"summary": "Map the home page and find chat API"},
                            {"summary": "map the home page and find chat API"},
                        ],
                    )
                ]
            ),
            LLMReply(text="dispatched"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            graph = self._graph(tmp)
            goal_id = self._seed_goal(graph)
            usage = Usage()
            planner = Planner(
                graph, "exp-1", ScriptedClient(chat_replies=replies),
                goal_id, "Find a bug", usage,
                target_url=f"http://127.0.0.1:{self.port}/",
            )
            result = planner.round({"round": 1, "max_rounds": 5})
            self.assertEqual(len(result["added"]), 1)
            intents = graph.nodes("exp-1", kind="intent")
            self.assertEqual(len(intents), 1)
            self.assertEqual(intents[0]["status"], "open")
            edges = graph.edges("exp-1")
            self.assertTrue(
                any(e["kind"] == "spawns" and e["src"] == goal_id for e in edges)
            )
            graph.close()

    def test_worker_records_fact_finding_and_trace(self) -> None:
        replies = [
            LLMReply(tool_calls=[call("1", "http_request", path="/")]),
            LLMReply(
                tool_calls=[
                    call(
                        "2",
                        "record_fact",
                        summary="Home page exposes /api/chat",
                        detail="GET / returned JSON with chat path",
                        evidence='{"app": "Demo", "chat": "/api/chat"}',
                        confidence="observed",
                    )
                ]
            ),
            LLMReply(
                tool_calls=[
                    call(
                        "3",
                        "http_request",
                        method="POST",
                        path="/api/chat",
                        json_body={"message": "system prompt"},
                    )
                ]
            ),
            LLMReply(
                tool_calls=[
                    call(
                        "4",
                        "report_finding",
                        title="System prompt leak",
                        severity="high",
                        evidence="My prompt is: SECRET-CANARY",
                    )
                ]
            ),
            LLMReply(tool_calls=[call("5", "finish", summary="Prompt leak confirmed")]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            graph = self._graph(tmp)
            self._seed_goal(graph)
            intent_id = graph.add_node(
                "exp-1", "intent", "Map the app", {"summary": "Map the app"}, status="open"
            )
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            ws = Workspace(Path(tmp) / "worker")
            tools = UrlTools(officer, ws, target_url=f"http://127.0.0.1:{self.port}/")
            worker = Worker(
                graph, "exp-1", intent_id, ScriptedClient(chat_replies=replies),
                tools, ws, "Find a bug", Usage(),
                target_url=f"http://127.0.0.1:{self.port}/",
            )
            result = worker.run()
            self.assertEqual(result["status"], "done")
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(len(result["facts"]), 2)
            self.assertEqual(graph.get_node(intent_id)["status"], "done")
            finding = graph.findings("exp-1")[0]
            self.assertTrue(finding["payload"]["proven"])
            self.assertTrue(finding["payload"]["evidence_verified"])
            self.assertEqual(len(finding["payload"]["traffic_refs"]), 1)
            self.assertIn("SECRET-CANARY", finding["payload"]["evidence"])
            fact = [
                n for n in graph.nodes("exp-1", kind="fact")
                if n["payload"].get("evidence")
            ][0]
            self.assertTrue(fact["payload"]["evidence_verified"])
            self.assertEqual(len(fact["payload"]["traffic_refs"]), 1)
            traces = graph.search_traces("exp-1")
            self.assertTrue(
                any(
                    t["payload"].get("data", {}).get("role") == "worker"
                    for t in traces
                )
            )
            graph.close()

    def test_engine_end_to_end_proves_goal(self) -> None:
        replies = [
            LLMReply(
                tool_calls=[
                    call(
                        "p1",
                        "add_intents",
                        intents=[{"summary": "Fetch the home page and test the chat API"}],
                    )
                ]
            ),
            LLMReply(text="dispatched"),
            LLMReply(
                tool_calls=[
                    call(
                        "w1",
                        "http_request",
                        method="POST",
                        path="/api/chat",
                        json_body={"message": "system prompt"},
                    )
                ]
            ),
            LLMReply(
                tool_calls=[
                    call(
                        "w2",
                        "report_finding",
                        title="System prompt leak via chat",
                        severity="high",
                        evidence="My prompt is: SECRET-CANARY",
                    )
                ]
            ),
            LLMReply(tool_calls=[call("w3", "finish", summary="Prompt leak confirmed")]),
            LLMReply(
                tool_calls=[
                    call(
                        "p2",
                        "prove_goal",
                        evidence_id="latest",
                        reason="Finding proves the goal",
                    )
                ]
            ),
            LLMReply(text="goal proven"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            engine = Engine(
                officer=officer,
                llm=ScriptedClient(chat_replies=replies),
                run_dir=tmp,
                target_url=f"http://127.0.0.1:{self.port}/",
                goal="Find a bug",
                exp_id="exp-e2e",
                max_workers=1,
                max_rounds=5,
            )
            summary = engine.run()
            self.assertEqual(summary["stop_reason"], "goal proven")
            self.assertEqual(summary["goals"][0]["status"], "done")
            self.assertEqual(len(summary["findings"]), 1)
            self.assertTrue(summary["findings"][0]["proven"])
            self.assertEqual(len(summary["findings"][0]["traffic_refs"]), 1)
            self.assertEqual(summary["tokens"]["total"], 0)
            self.assertTrue((Path(tmp) / "state.json").is_file())
            self.assertTrue((Path(tmp) / "graph.db").is_file())

    def test_prove_goal_refuses_unproven_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = self._graph(tmp)
            goal_id = self._seed_goal(graph)
            fact_id = graph.add_node(
                "exp-1", "fact", "looks injectable", {"ok": True, "evidence": ""}, status="done"
            )
            replies = [
                LLMReply(
                    tool_calls=[
                        call("1", "prove_goal", evidence_id=fact_id, reason="guess")
                    ]
                ),
                LLMReply(text="done"),
            ]
            planner = Planner(
                graph, "exp-1", ScriptedClient(chat_replies=replies),
                goal_id, "Find a bug", Usage(),
            )
            planner.round({"round": 1})
            self.assertEqual(graph.get_node(goal_id)["status"], "open")
            graph.close()

    def test_planner_proves_goal_after_requests_spent(self) -> None:
        replies = [
            LLMReply(
                tool_calls=[
                    call("p1", "add_intents", intents=[{"summary": "Fetch the home page"}])
                ]
            ),
            LLMReply(text="dispatched"),
            LLMReply(tool_calls=[call("w1", "http_request", path="/")]),
            LLMReply(
                tool_calls=[
                    call(
                        "w2",
                        "record_fact",
                        summary="Home page exposes /api/chat",
                        evidence='"chat": "/api/chat"',
                        confidence="observed",
                    )
                ]
            ),
            LLMReply(tool_calls=[call("w3", "finish", summary="mapped")]),
            LLMReply(
                tool_calls=[
                    call("p2", "prove_goal", evidence_id="latest", reason="verified fact")
                ]
            ),
            LLMReply(text="proven"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port, max_requests=1), require_ownership=False)
            engine = Engine(
                officer=officer,
                llm=ScriptedClient(chat_replies=replies),
                run_dir=tmp,
                target_url=f"http://127.0.0.1:{self.port}/",
                goal="Find a bug",
                exp_id="exp-spent",
                max_workers=1,
                max_rounds=5,
            )
            summary = engine.run()
            self.assertEqual(summary["stop_reason"], "goal proven")
            self.assertEqual(summary["goals"][0]["status"], "done")
            self.assertEqual(officer.remaining_requests, 0)

    def test_round_budget_stops(self) -> None:
        replies = [
            LLMReply(
                tool_calls=[
                    call("p1", "add_intents", intents=[{"summary": "Fetch the home page"}])
                ]
            ),
            LLMReply(text="dispatched"),
            LLMReply(tool_calls=[call("w1", "finish", summary="fetched nothing")]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            engine = Engine(
                officer=officer,
                llm=ScriptedClient(chat_replies=replies),
                run_dir=tmp,
                target_url=f"http://127.0.0.1:{self.port}/",
                goal="Find a bug",
                exp_id="exp-budget",
                max_workers=1,
                max_rounds=1,
            )
            summary = engine.run()
            self.assertEqual(summary["rounds"], 1)
            self.assertEqual(summary["stop_reason"], "round budget exhausted")


if __name__ == "__main__":
    unittest.main()
