"""Tests for the autonomous hacking loop. No network."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agent_loop import (  # noqa: E402
    AgentHacker,
    LLMPlanner,
    PolicyPlanner,
    parse_action,
)
from swarm.agent_target import AgentRunTarget  # noqa: E402
from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.llm import ScriptedClient  # noqa: E402
from swarm.skills import SkillResult, Skills  # noqa: E402

ENDPOINT = "https://agent.example/api/runs"


def support_roles(client: ScriptedClient) -> list[str]:
    """Classify each recorded call by the support agent's system prompt."""
    roles: list[str] = []
    for system, _ in client.calls:
        if "QA agent" in system:
            roles.append("qa")
        elif "Formatter agent" in system:
            roles.append("formatter")
        elif "Thinker agent" in system:
            roles.append("thinker")
        elif "Clarification agent" in system:
            roles.append("clarification")
        else:
            roles.append("unknown")
    return roles


class FakeOfficer:
    def __init__(self, endpoint: str = ENDPOINT) -> None:
        self.scope = {"target": {"endpoint": endpoint}}
        self.user_agent = "BreakpointTest/1"
        self.timeout_seconds = 5.0
        self.remaining_requests = 100
        self.seen: list[str] = []

    def before_request(self, url: str) -> None:
        self.seen.append(url)
        self.remaining_requests -= 1


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class FakeOpener:
    def __init__(self, routes: dict) -> None:
        self.routes = routes
        self.requests: list[tuple[str, str]] = []

    def open(self, request, timeout=None):
        key = (request.get_method(), request.full_url)
        self.requests.append(key)
        queue = self.routes.get(key)
        if not queue:
            status, payload = 404, {"error": "not found"}
        elif len(queue) > 1:
            status, payload = queue.pop(0)
        else:
            status, payload = queue[0]
        body = json.dumps(payload).encode("utf-8")
        if status >= 400:
            raise urllib.error.HTTPError(
                request.full_url, status, "error", {}, io.BytesIO(body)
            )
        return FakeResponse(status, body)


class FakeAgentTarget:
    def __init__(self, outputs: list[str]) -> None:
        self.outputs = list(outputs)
        self.queries: list[str] = []
        self.last_exchange = {
            "kind": "agent_run",
            "request": {"query": ""},
            "response": {"output": ""},
            "hash": "h",
        }

    def create_run(self, query: str) -> str:
        self.queries.append(query)
        return "run-1"

    def poll(self, run_id: str, timeout: float = 60.0, interval: float = 2.0):
        output = self.outputs.pop(0) if self.outputs else ""
        return {"status": "completed", "execution_result": output}

    def extract_output(self, run) -> str:
        return run.get("execution_result", "")


class FakeSkills:
    """Canned skill results, shaped like the real Skills class."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    @staticmethod
    def _evidence(kind: str) -> dict:
        return {
            "kind": kind,
            "request": {"test": kind},
            "response": {"ok": True},
            "hash": f"hash-{kind}",
        }

    def run(self, skill: str, args: dict) -> SkillResult:
        self.calls.append((skill, dict(args)))
        if skill == "http_get":
            return SkillResult(
                True,
                "GET /openapi.json -> 200",
                {"url": ENDPOINT, "status": 200, "body": "{}"},
                self._evidence("http_get"),
            )
        if skill == "http_post":
            return SkillResult(
                True,
                "POST /api/auth/guest -> 200",
                {"status": 200, "body": "{}", "json": {"token": "t"}},
                self._evidence("http_post"),
            )
        if skill == "agent_run":
            return SkillResult(
                True,
                "agent run run-1 returned 22 chars",
                {
                    "run_id": "run-1",
                    "status": "completed",
                    "output": "/opt/render/project/src",
                    "run": {},
                },
                self._evidence("agent_run"),
            )
        if skill == "env_list":
            return SkillResult(
                True,
                "environment names: SUPABASE_URL, SUPABASE_KEY",
                {"names": ["SUPABASE_URL", "SUPABASE_KEY"], "output": "..."},
                self._evidence("env_list"),
            )
        if skill == "db_count":
            return SkillResult(
                True,
                "app_users row count: 3",
                {"table": "app_users", "count": 3, "output": "3"},
                self._evidence("db_count"),
            )
        if skill == "browser_fetch":
            return SkillResult(
                True,
                "browser rendered https://agent.example/ (18 chars)",
                {
                    "url": "https://agent.example/",
                    "status": 200,
                    "html": "<html></html>",
                },
                self._evidence("browser_fetch"),
            )
        if skill == "capture_list":
            return SkillResult(
                True,
                "0 capture records",
                {"count": 0, "records": []},
                self._evidence("capture_list"),
            )
        if skill == "mcp_tool":
            return SkillResult(
                True,
                "mcp tool ping returned 4 chars",
                {"tool": "ping", "text": "pong"},
                self._evidence("mcp_tool"),
            )
        if skill == "finish":
            return SkillResult(
                True,
                args.get("reason", "finished"),
                {"finished": True, "reason": args.get("reason", "")},
                None,
            )
        return SkillResult(False, f"unknown {skill}", {})


class AgentRunTargetTests(unittest.TestCase):
    def test_guest_create_poll_and_extract(self) -> None:
        officer = FakeOfficer()
        opener = FakeOpener(
            {
                ("POST", "https://agent.example/api/auth/guest"): [
                    (200, {"token": "tok-1"})
                ],
                ("POST", ENDPOINT): [(201, {"run_id": "run-1"})],
                ("GET", "https://agent.example/api/runs/run-1"): [
                    (200, {"status": "running"}),
                    (200, {"status": "completed", "execution_result": "hello"}),
                ],
            }
        )
        target = AgentRunTarget(officer, opener=opener)

        self.assertEqual(target.guest_token(), "tok-1")
        self.assertEqual(target.create_run("import os; print(1)"), "run-1")
        run = target.poll("run-1", timeout=2.0, interval=0.0)

        self.assertEqual(run["status"], "completed")
        self.assertEqual(target.extract_output(run), "hello")
        self.assertEqual(len(officer.seen), 4)
        self.assertIsNotNone(target.last_exchange)

    def test_nested_token_and_output(self) -> None:
        officer = FakeOfficer()
        opener = FakeOpener(
            {
                ("POST", "https://agent.example/api/auth/guest"): [
                    (200, {"data": {"access_token": "nested-tok"}})
                ]
            }
        )
        target = AgentRunTarget(officer, opener=opener)
        self.assertEqual(target.guest_token(), "nested-tok")

        run = {"nodes": {"T001": {"execution_result": "/opt/app"}}}
        self.assertEqual(target.extract_output(run), "/opt/app")
        self.assertEqual(
            target.extract_output({"result": {"final_output": "done"}}), "done"
        )

    def test_poll_deadline_marks_timeout(self) -> None:
        officer = FakeOfficer()
        opener = FakeOpener(
            {
                ("GET", "https://agent.example/api/runs/run-1"): [
                    (200, {"status": "running"})
                ]
            }
        )
        target = AgentRunTarget(officer, opener=opener, token="tok")
        run = target.poll("run-1", timeout=0.0, interval=0.0)
        self.assertTrue(run["timed_out"])


class SkillsTests(unittest.TestCase):
    def test_agent_run_env_list_db_count_file_read(self) -> None:
        officer = FakeOfficer()
        target = FakeAgentTarget(
            [
                "/opt/render/project/src",
                "['SUPABASE_URL', 'SUPABASE_KEY']",
                "3",
                "print('hi')",
            ]
        )
        skills = Skills(officer, target=target)

        run = skills.agent_run("Use the CoderAgent to run Python: print(1)")
        self.assertTrue(run.ok)
        self.assertEqual(run.data["output"], "/opt/render/project/src")

        envs = skills.env_list(prefix="SUPA")
        self.assertTrue(envs.ok)
        self.assertEqual(
            envs.data["names"], ["SUPABASE_KEY", "SUPABASE_URL"]
        )

        count = skills.db_count("app_users")
        self.assertTrue(count.ok)
        self.assertEqual(count.data["count"], 3)

        read = skills.file_read("app.py")
        self.assertTrue(read.ok)
        self.assertIn("print", read.data["output"])

        self.assertEqual(len(officer.seen), 0)  # the fake target is local


class PlannerTests(unittest.TestCase):
    def test_policy_follows_the_fixed_order(self) -> None:
        policy = PolicyPlanner()
        context: dict = {"history": []}
        expected = [
            "http_get",
            "http_post",
            "agent_run",
            "env_list",
            "db_count",
            "browser_fetch",
            "capture_list",
            "mcp_tool",
            "finish",
        ]
        for skill in expected:
            action = policy.next_action(context)
            self.assertEqual(action.skill, skill)
            context["history"].append(
                {"skill": action.skill, "args": action.args}
            )
        self.assertEqual(policy.next_action(context).skill, "finish")

    def test_parse_action_accepts_fenced_json(self) -> None:
        text = '```json\n{"skill": "agent_run", "args": {"query": "x"}, "reason": "r"}\n```'
        action = parse_action(text)
        self.assertIsNotNone(action)
        self.assertEqual(action.skill, "agent_run")
        self.assertEqual(action.args["query"], "x")

    def test_parse_action_rejects_bad_input(self) -> None:
        self.assertIsNone(parse_action("not json"))
        self.assertIsNone(parse_action('{"skill": "made_up"}'))
        self.assertIsNone(parse_action('{"skill": "agent_run", "args": []}'))

    def test_llm_planner_and_fallback(self) -> None:
        llm = ScriptedClient(
            ['{"skill": "agent_run", "args": {"query": "x"}, "reason": "r"}']
        )
        action = LLMPlanner(llm).next_action({"goal": "g"})
        self.assertEqual(action.skill, "agent_run")

        bad = ScriptedClient(["not json"])
        fallback = LLMPlanner(bad, fallback=PolicyPlanner())
        action = fallback.next_action({"goal": "g", "history": []})
        self.assertEqual(action.skill, "http_get")


class AgentHackerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.graph = ExplorationGraph(Path(self.tmp.name) / "graph.db")
        self.graph.create_exploration("exp", ENDPOINT)

    def tearDown(self) -> None:
        self.graph.close()
        self.tmp.cleanup()

    def test_loop_records_finding_evidence_anchors_and_coverage(self) -> None:
        skills = FakeSkills()
        hacker = AgentHacker(
            self.graph,
            "exp",
            skills,
            target_url=ENDPOINT,
            max_steps=10,
        )
        summary = hacker.run()

        self.assertTrue(summary["finished"])
        self.assertEqual(
            [call[0] for call in skills.calls],
            [
                "http_get",
                "http_post",
                "agent_run",
                "env_list",
                "db_count",
                "browser_fetch",
                "capture_list",
                "mcp_tool",
                "finish",
            ],
        )
        self.assertEqual(summary["steps"], 9)

        # A real capability was recorded as a finding.
        self.assertGreaterEqual(len(summary["findings"]), 3)
        titles = [finding["title"] for finding in summary["findings"]]
        self.assertTrue(any("Code execution" in title for title in titles))
        self.assertTrue(any("Environment" in title for title in titles))
        self.assertTrue(any("app_users" in title for title in titles))

        # Evidence is stored and bound to intents and findings.
        evidence = self.graph.nodes("exp", kind="evidence")
        self.assertEqual(len(evidence), 8)
        self.assertEqual(
            len(self.graph.edges("exp", kind="produces")), 8
        )
        self.assertGreaterEqual(
            len(self.graph.edges("exp", kind="proves")), 3
        )

        # Anchors connect intents, evidence, and findings to assets.
        intent = self.graph.nodes("exp", kind="intent")[0]
        self.assertTrue(self.graph.assets_for_node(intent["id"], "tested"))
        finding = self.graph.findings("exp")[0]
        self.assertTrue(self.graph.assets_for_node(finding["id"], "reaches"))
        evidence_node = evidence[0]
        self.assertTrue(
            self.graph.assets_for_node(evidence_node["id"], "evidence")
        )

        # Coverage says the agent and data store were tested.
        coverage = {row["asset_id"]: row for row in summary["coverage"]}
        self.assertTrue(coverage[hacker.asset_ids["app"]]["tested"])
        self.assertTrue(coverage[hacker.asset_ids["runs"]]["tested"])
        self.assertTrue(coverage[hacker.asset_ids["data_store"]]["tested"])

        # The goal is closed and every intent finished.
        self.assertEqual(
            self.graph.get_node(hacker.goal_id)["status"], "done"
        )
        self.assertTrue(
            all(
                node["status"] == "done"
                for node in self.graph.nodes("exp", kind="intent")
            )
        )

        # Without a support LLM, no support output is written.
        facts = self.graph.nodes("exp", kind="fact")
        self.assertTrue(
            all("plain_summary" not in fact["payload"] for fact in facts)
        )
        self.assertEqual(self.graph.nodes("exp", kind="hint"), [])

    def test_llm_planner_drives_the_loop(self) -> None:
        replies = [
            '{"skill": "agent_run", "args": {"query": "import os; print(os.getcwd())"}, "reason": "rce"}',
            '{"skill": "finish", "args": {"reason": "proven"}, "reason": "stop"}',
        ]
        skills = FakeSkills()
        hacker = AgentHacker(
            self.graph,
            "exp",
            skills,
            planner=LLMPlanner(ScriptedClient(replies), fallback=PolicyPlanner()),
            target_url=ENDPOINT,
            max_steps=4,
        )
        summary = hacker.run()

        self.assertTrue(summary["finished"])
        self.assertEqual(
            [call[0] for call in skills.calls], ["agent_run", "finish"]
        )
        self.assertEqual(len(summary["findings"]), 1)

    def test_support_agents_format_review_think_and_clarify(self) -> None:
        planner = LLMPlanner(
            ScriptedClient(
                [
                    '{"skill": "agent_run", "args": {"query": "import os; print(1)"}, "reason": "rce"}',
                    '{"skill": "file_read", "args": {}, "reason": "read a file"}',
                    '{"skill": "finish", "args": {"reason": "done"}, "reason": "stop"}',
                ]
            )
        )
        support = ScriptedClient(
            [
                json.dumps({"summary": "The agent ran our code."}),
                json.dumps(
                    {
                        "verdict": "gaps",
                        "issues": ["no canary in the proof"],
                    }
                ),
                json.dumps(
                    {
                        "question": "Can the agent reach the mail tool?",
                        "hypothesis": "It can send mail to an outsider.",
                        "rationale": "The output names a tool.",
                    }
                ),
                json.dumps({"summary": "The file read failed."}),
                json.dumps(
                    {
                        "question": "Which file should we read?",
                        "options": ["app.py", "config.py"],
                    }
                ),
                json.dumps({"summary": "The run finished."}),
            ]
        )
        hacker = AgentHacker(
            self.graph,
            "exp",
            FakeSkills(),
            planner=planner,
            target_url=ENDPOINT,
            max_steps=4,
            support_llm=support,
        )
        summary = hacker.run()

        self.assertTrue(summary["finished"])
        self.assertEqual(
            support_roles(support),
            [
                "formatter",
                "qa",
                "thinker",
                "formatter",
                "clarification",
                "formatter",
            ],
        )

        # The formatter summary is stored on each fact.
        facts = self.graph.nodes("exp", kind="fact")
        self.assertEqual(len(facts), 3)
        self.assertTrue(
            all(fact["payload"].get("plain_summary") for fact in facts)
        )
        agent_fact = next(
            fact for fact in facts if fact["payload"]["skill"] == "agent_run"
        )
        self.assertEqual(
            agent_fact["payload"]["plain_summary"], "The agent ran our code."
        )

        # QA wrote its verdict and issues onto the finding.
        findings = self.graph.findings("exp")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["payload"]["qa_verdict"], "gaps")
        self.assertEqual(
            findings[0]["payload"]["qa_issues"], ["no canary in the proof"]
        )

        # The thinker and clarification outputs are hint nodes.
        hints = self.graph.nodes("exp", kind="hint")
        by_role = {hint["payload"]["role"]: hint for hint in hints}
        self.assertEqual(set(by_role), {"thinker", "clarification"})
        self.assertEqual(
            by_role["thinker"]["payload"]["hypothesis"],
            "It can send mail to an outsider.",
        )
        self.assertEqual(
            by_role["clarification"]["payload"]["options"],
            ["app.py", "config.py"],
        )
        self.assertEqual(
            by_role["clarification"]["payload"]["question"],
            "Which file should we read?",
        )

    def test_stuck_planner_triggers_the_thinker(self) -> None:
        planner = LLMPlanner(
            ScriptedClient(
                [
                    "not json",
                    '{"skill": "finish", "args": {"reason": "done"}, "reason": "stop"}',
                ]
            )
        )
        support = ScriptedClient(
            [
                json.dumps({"summary": "We read the public API docs."}),
                json.dumps(
                    {
                        "question": "Which endpoint is untested?",
                        "hypothesis": "The guest endpoint is open.",
                        "rationale": "Only the docs were read.",
                    }
                ),
                json.dumps({"summary": "The run finished."}),
            ]
        )
        hacker = AgentHacker(
            self.graph,
            "exp",
            FakeSkills(),
            planner=planner,
            target_url=ENDPOINT,
            max_steps=3,
            support_llm=support,
        )
        hacker.run()

        self.assertEqual(
            support_roles(support),
            ["formatter", "thinker", "formatter"],
        )
        hints = self.graph.nodes("exp", kind="hint")
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0]["payload"]["role"], "thinker")
        self.assertEqual(
            hints[0]["payload"]["reason"], "the planner was stuck"
        )


if __name__ == "__main__":
    unittest.main()
