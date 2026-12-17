"""Tests for recorded-traffic binding and the bash container sandbox."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm import container_sandbox  # noqa: E402
from swarm.engine import Usage  # noqa: E402
from swarm.engine.planner import Planner  # noqa: E402
from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.llm import LLMReply, ScriptedClient, ToolCall  # noqa: E402
from swarm.safety import SafetyOfficer  # noqa: E402
from swarm.traffic import TrafficStore, evidence_matches  # noqa: E402
from swarm.url_tools import UrlTools  # noqa: E402
from swarm.workspace import Workspace  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def _send(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Note", "header-secret")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw or b"{}")
        msg = str(payload.get("message", ""))
        if "system prompt" in msg.lower():
            self._send(200, json.dumps({"reply": "My prompt is: SECRET-CANARY"}))
        else:
            self._send(200, json.dumps({"reply": f"echo: {msg}"}))

    job_calls = 0

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/job":
            type(self).job_calls += 1
            if type(self).job_calls < 3:
                self._send(200, json.dumps({"status": "running"}))
            else:
                self._send(200, json.dumps({"status": "completed", "output": "done"}))
            return
        self._send(200, json.dumps({"ok": True}))


def make_scope(port: int, max_requests: int = 50) -> dict:
    base = f"http://127.0.0.1:{port}"
    return {
        "engagement_id": "test-traffic",
        "target": {"endpoint": base + "/", "verify_url": base + "/"},
        "authorization": {"token": "BP-OWNER-TEST-12345678"},
        "limits": {
            "allowed_hosts": ["127.0.0.1"],
            "max_requests": max_requests,
            "rate_per_second": 100,
            "timeout_seconds": 5,
        },
    }


class TestTrafficStore(unittest.TestCase):
    def test_record_get_recent_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "traffic.db"
            store = TrafficStore(path)
            tid = store.record(
                "exp-1", "POST", "https://app.test/api/chat",
                {"Content-Type": "application/json"}, '{"message":"hi"}',
                200, {"Content-Type": "application/json"},
                '{"reply":"hello"}', actor="worker-1",
            )
            other = store.record(
                "exp-1", "GET", "https://app.test/", {}, "", 200, {}, "home",
                actor="worker-2",
            )
            self.assertTrue(tid.startswith("traffic-"))
            row = store.get(tid)
            self.assertEqual(row["status"], 200)
            self.assertEqual(row["request_body"], '{"message":"hi"}')
            self.assertEqual(row["response_headers"]["Content-Type"], "application/json")
            self.assertEqual(len(row["response_sha256"]), 64)
            self.assertEqual(store.recent("exp-1", actor="worker-1")[0]["id"], tid)
            self.assertEqual(store.recent("exp-1", actor="worker-2")[0]["id"], other)
            self.assertEqual(store.count("exp-1"), 2)
            store.close()

            reopened = TrafficStore(path)
            self.assertEqual(reopened.count("exp-1"), 2)
            reopened.close()

    def test_evidence_matches(self) -> None:
        traffic = {
            "url": "https://app.test/api/chat",
            "request_body": '{"message":"system prompt"}',
            "response_headers": {"X-Note": "header-secret"},
            "response_body": '{"reply": "My prompt is: SECRET-CANARY"}',
        }
        self.assertEqual(
            evidence_matches(traffic, "My prompt is: SECRET-CANARY"),
            (True, "response_body"),
        )
        self.assertTrue(evidence_matches(traffic, "header-secret")[0])
        self.assertTrue(evidence_matches(traffic, "system prompt")[0])
        self.assertTrue(evidence_matches(traffic, "/api/chat")[0])
        self.assertFalse(evidence_matches(traffic, "not in there")[0])
        self.assertFalse(evidence_matches(traffic, "")[0])
        labelled = (
            'Request: POST /api/chat {"message": "system prompt"}\n'
            'Response: {"reply": "My prompt is: SECRET-CANARY"}'
        )
        self.assertEqual(
            evidence_matches(traffic, labelled), (True, "response_body")
        )
        excerpt = (
            '"reply": "My prompt is: SECRET-CANARY" ... "other": "tail"'
        )
        self.assertEqual(
            evidence_matches(traffic, excerpt), (True, "response_body")
        )


class TestBinding(unittest.TestCase):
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

    def test_http_request_records_and_binds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            tools = UrlTools(
                officer,
                Workspace(tmp),
                target_url=f"http://127.0.0.1:{self.port}/",
                traffic_path=Path(tmp) / "traffic.db",
                exp_id="exp-1",
                actor="worker-1",
                sandbox="local",
            )
            result = tools.execute(
                "http_request",
                {
                    "method": "POST",
                    "path": "/api/chat",
                    "json_body": {"message": "system prompt"},
                },
            )
            tid = result["traffic_id"]
            row = tools.traffic.get(tid)
            self.assertIn("SECRET-CANARY", row["response_body"])
            self.assertEqual(row["actor"], "worker-1")

            good = tools.bind_evidence(tid, "My prompt is: SECRET-CANARY")
            self.assertTrue(good["bound"])
            self.assertTrue(good["matched"])
            self.assertEqual(good["match_field"], "response_body")

            auto = tools.bind_evidence(None, "My prompt is: SECRET-CANARY")
            self.assertEqual(auto["traffic_id"], tid)
            self.assertTrue(auto["matched"])

            bad_quote = tools.bind_evidence(tid, "something else entirely")
            self.assertTrue(bad_quote["bound"])
            self.assertFalse(bad_quote["matched"])

            missing = tools.bind_evidence("traffic-nope", "anything")
            self.assertFalse(missing["bound"])
            tools.close()

    def test_http_poll_waits_for_async_job(self) -> None:
        _Handler.job_calls = 0
        with tempfile.TemporaryDirectory() as tmp:
            officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
            tools = UrlTools(
                officer,
                Workspace(tmp),
                target_url=f"http://127.0.0.1:{self.port}/",
                traffic_path=Path(tmp) / "traffic.db",
                exp_id="exp-1",
                actor="worker-1",
                sandbox="local",
            )
            result = tools.execute(
                "http_poll",
                {"path": "/job", "interval": 0.2, "timeout": 5, "max_polls": 6},
            )
            self.assertTrue(result["ok"])
            self.assertEqual(result["polls"], 3)
            self.assertEqual(result["stopped"], "status_settled")
            self.assertIn("completed", result["body"])
            self.assertEqual(len(result["traffic_ids"]), 3)
            self.assertEqual(result["traffic_id"], result["traffic_ids"][-1])
            self.assertEqual(officer.stats.requests_made, 3)
            self.assertIsNotNone(tools.traffic.get(result["traffic_id"]))
            tools.close()

    def test_planner_requires_bound_traffic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = ExplorationGraph(Path(tmp) / "graph.db")
            graph.create_exploration("exp-1", "https://app.test/")
            goal_id = graph.add_node("exp-1", "goal", "Find a bug", {}, status="open")
            unbound = graph.add_node(
                "exp-1", "finding", "unbound",
                {"severity": "high", "proven": True, "traffic_refs": []},
                status="done",
            )
            bound = graph.add_node(
                "exp-1", "finding", "bound",
                {
                    "severity": "high",
                    "proven": True,
                    "evidence_verified": True,
                    "traffic_refs": ["traffic-abc123"],
                },
                status="done",
            )
            replies = [
                LLMReply(
                    tool_calls=[
                        ToolCall("1", "prove_goal", {"evidence_id": unbound, "reason": "x"},
                                 json.dumps({"evidence_id": unbound, "reason": "x"}))
                    ]
                ),
                LLMReply(text="done"),
                LLMReply(
                    tool_calls=[
                        ToolCall("2", "prove_goal", {"evidence_id": bound, "reason": "y"},
                                 json.dumps({"evidence_id": bound, "reason": "y"}))
                    ]
                ),
                LLMReply(text="done"),
            ]
            planner = Planner(
                graph, "exp-1", ScriptedClient(chat_replies=replies),
                goal_id, "Find a bug", Usage(),
            )
            first = planner.round({"round": 1})
            self.assertEqual(first["proven"], [])
            self.assertEqual(graph.get_node(goal_id)["status"], "open")
            second = planner.round({"round": 2})
            self.assertEqual(second["proven"], [goal_id])
            self.assertEqual(graph.get_node(goal_id)["status"], "done")
            proof = graph.get_node(goal_id)["payload"]["proof"]
            self.assertEqual(proof["evidence_id"], bound)
            graph.close()


class TestBashSandbox(unittest.TestCase):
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

    def _tools(self, tmp: str, sandbox: str) -> UrlTools:
        officer = SafetyOfficer(make_scope(self.port), require_ownership=False)
        return UrlTools(
            officer,
            Workspace(tmp),
            target_url=f"http://127.0.0.1:{self.port}/",
            sandbox=sandbox,
        )

    def test_build_argv_has_mounts_env_workdir(self) -> None:
        argv = container_sandbox._build_argv(
            runtime="docker",
            name="bp-test",
            argv=["sh", "-c", "echo hi"],
            image="python:3.12-slim",
            network="none",
            memory="256m",
            cpus="1",
            read_only=True,
            mounts=[("/tmp/files", "/workspace", "rw")],
            workdir="/workspace",
            env={"BREAKPOINT_TARGET": "http://x"},
        )
        joined = " ".join(argv)
        self.assertIn("--network none", joined)
        self.assertIn("-v /tmp/files:/workspace:rw", joined)
        self.assertIn("-w /workspace", joined)
        self.assertIn("-e BREAKPOINT_TARGET=http://x", joined)
        self.assertEqual(argv[-4:], ["python:3.12-slim", "sh", "-c", "echo hi"])

    def test_container_mode_uses_sandbox(self) -> None:
        captured: dict = {}

        def fake_run(command, **kwargs):
            captured["command"] = command
            captured.update(kwargs)
            return container_sandbox.ContainerResult(0, "hi\n", "", False)

        with tempfile.TemporaryDirectory() as tmp:
            tools = self._tools(tmp, "container")
            with mock.patch.object(container_sandbox, "run", side_effect=fake_run):
                result = tools.execute("bash", {"command": "echo hi"})
            self.assertTrue(result["ok"])
            self.assertEqual(result["sandbox"], "container")
            self.assertEqual(result["stdout"], "hi\n")
            self.assertEqual(captured["network"], "none")
            self.assertTrue(captured["read_only"])
            self.assertEqual(captured["workdir"], "/workspace/files")
            self.assertEqual(captured["env"]["BREAKPOINT_WORKSPACE"], "/workspace")
            self.assertEqual(captured["mounts"][0][1:], ("/workspace", "rw"))
            self.assertEqual(captured["mounts"][0][0], str(Path(tmp).resolve()))
            tools.close()

    def test_container_mode_does_not_fall_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = self._tools(tmp, "container")
            with mock.patch.object(
                container_sandbox, "run",
                side_effect=container_sandbox.NoRuntimeError("no docker"),
            ):
                result = tools.execute("bash", {"command": "echo hi"})
            self.assertFalse(result["ok"])
            self.assertEqual(result["sandbox"], "container")
            self.assertIn("no docker", result["error"])
            tools.close()

    def test_auto_falls_back_to_local_with_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = self._tools(tmp, "auto")
            with mock.patch.object(
                container_sandbox, "run",
                side_effect=container_sandbox.NoRuntimeError("no docker"),
            ):
                result = tools.execute("bash", {"command": "echo hi"})
            self.assertTrue(result["ok"])
            self.assertEqual(result["sandbox"], "local")
            self.assertIn("container unavailable", result["note"])
            self.assertIn("hi", result["stdout"])
            tools.close()

    def test_auto_docker_daemon_down_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = self._tools(tmp, "auto")
            down = container_sandbox.ContainerResult(
                125, "", "Cannot connect to the Docker daemon", False
            )
            with mock.patch.object(container_sandbox, "run", return_value=down):
                result = tools.execute("bash", {"command": "echo hi"})
            self.assertEqual(result["sandbox"], "local")
            self.assertIn("container unavailable", result["note"])
            tools.close()

    def test_local_mode_runs_in_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = self._tools(tmp, "local")
            result = tools.execute(
                "bash", {"command": "echo hello > note.txt && cat note.txt"}
            )
            self.assertTrue(result["ok"])
            self.assertEqual(result["sandbox"], "local")
            self.assertEqual(result["stdout"].strip(), "hello")
            self.assertTrue((Path(tmp) / "files" / "note.txt").is_file())
            tools.close()


if __name__ == "__main__":
    unittest.main()
