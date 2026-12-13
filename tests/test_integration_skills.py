"""Tests for the MCP, browser, and capture skills. No network, no browser."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agent_loop import LLMPlanner, PolicyPlanner, parse_action  # noqa: E402
from swarm.browser import BrowserResult  # noqa: E402
from swarm.llm import ScriptedClient  # noqa: E402
from swarm.mcp import MCPError  # noqa: E402
from swarm.skills import (  # noqa: E402
    SKILL_NAMES,
    SKILL_SCHEMA,
    SkillResult,
    Skills,
)

ENDPOINT = "https://agent.example/api/runs"
INTEGRATIONS = ("mcp_tool", "browser_fetch", "capture_list")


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


class FakeMCPClient:
    def __init__(self, reply: dict | None = None, error: Exception | None = None) -> None:
        self.reply = reply or {
            "content": [{"type": "text", "text": "pong"}],
            "isError": False,
        }
        self.error = error
        self.calls: list[tuple[str, dict, float | None]] = []
        self.closed = False

    def call_tool(self, name, arguments=None, timeout=None):
        self.calls.append((name, dict(arguments or {}), timeout))
        if self.error is not None:
            raise self.error
        return self.reply

    def close(self) -> None:
        self.closed = True


class FakeMCPFactory:
    def __init__(self, client: FakeMCPClient) -> None:
        self.client = client
        self.commands: list[object] = []
        self.kwargs: list[dict] = []

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        self.kwargs.append(kwargs)
        return self.client


class FakeBrowser:
    def __init__(
        self,
        result: BrowserResult | None = None,
        error: Exception | None = None,
    ) -> None:
        self.result = result or BrowserResult(
            "https://agent.example/", 200, "<html>hi</html>"
        )
        self.error = error
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error is not None:
            raise self.error
        return self.result


CAPTURES = [
    {
        "method": "POST",
        "url": "https://api.example.test/chat",
        "status": 200,
        "page_url": "https://app.example.test",
        "request": "hi",
        "response": "there",
        "captured_at": "t1",
        "record_sha256": "a",
    },
    {
        "method": "GET",
        "url": "https://api.example.test/users",
        "status": 200,
        "page_url": "https://app.example.test",
        "request": "",
        "response": "[]",
        "captured_at": "t2",
        "record_sha256": "b",
    },
    {
        "method": "GET",
        "url": "https://other.example.test/x",
        "status": 404,
        "page_url": "https://other.example.test",
        "request": "",
        "response": "no",
        "captured_at": "t3",
        "record_sha256": "c",
    },
]


def fake_reader(records):
    def read(path):
        return list(records)

    return read


class RegistrationTests(unittest.TestCase):
    def test_names_and_schema_include_integrations(self) -> None:
        schema = {item["skill"]: item for item in SKILL_SCHEMA}
        for name in INTEGRATIONS:
            self.assertIn(name, SKILL_NAMES)
            self.assertIn(name, schema)
            self.assertTrue(schema[name]["description"])
            self.assertIsInstance(schema[name]["args"], dict)

    def test_parse_action_accepts_integrations(self) -> None:
        for name in INTEGRATIONS:
            action = parse_action(f'{{"skill": "{name}", "args": {{}}}}')
            self.assertIsNotNone(action)
            self.assertEqual(action.skill, name)

    def test_llm_planner_prompt_lists_integrations(self) -> None:
        llm = ScriptedClient(
            ['{"skill": "finish", "args": {}, "reason": "done"}']
        )
        LLMPlanner(llm).next_action({"goal": "g", "history": []})
        prompt = llm.calls[0][1]
        for name in INTEGRATIONS:
            self.assertIn(name, prompt)

    def test_llm_planner_can_choose_an_integration(self) -> None:
        llm = ScriptedClient(
            [
                '{"skill": "browser_fetch", "args": {"path": "/"}, '
                '"reason": "render"}'
            ]
        )
        action = LLMPlanner(llm).next_action({"goal": "g", "history": []})
        self.assertEqual(action.skill, "browser_fetch")

    def test_policy_planner_can_choose_integrations(self) -> None:
        policy = PolicyPlanner()
        context: dict = {"history": []}
        chosen: list[str] = []
        for _ in range(20):
            action = policy.next_action(context)
            chosen.append(action.skill)
            if action.skill == "finish":
                break
            context["history"].append(
                {"skill": action.skill, "args": action.args}
            )
        for name in INTEGRATIONS:
            self.assertIn(name, chosen)


class IntegrationSkillTests(unittest.TestCase):
    def make(self, **kwargs) -> tuple[FakeOfficer, Skills]:
        officer = FakeOfficer()
        return officer, Skills(officer, **kwargs)

    def test_mcp_tool_calls_the_tool_and_closes(self) -> None:
        client = FakeMCPClient()
        factory = FakeMCPFactory(client)
        _, skills = self.make(mcp_factory=factory)

        result = skills.run(
            "mcp_tool",
            {
                "command": ["python3", "server.py"],
                "tool": "echo",
                "arguments": {"text": "hi"},
            },
        )

        self.assertIsInstance(result, SkillResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["text"], "pong")
        self.assertEqual(result.data["tool"], "echo")
        self.assertEqual(client.calls, [("echo", {"text": "hi"}, 30.0)])
        self.assertTrue(client.closed)
        self.assertEqual(factory.commands, [["python3", "server.py"]])
        self.assertEqual(result.evidence["kind"], "mcp")

    def test_mcp_tool_reports_a_server_error(self) -> None:
        client = FakeMCPClient(error=MCPError("boom"))
        _, skills = self.make(mcp_factory=FakeMCPFactory(client))

        result = skills.run("mcp_tool", {"command": "server", "tool": "x"})

        self.assertIsInstance(result, SkillResult)
        self.assertFalse(result.ok)
        self.assertIn("boom", result.summary)
        self.assertTrue(client.closed)

    def test_mcp_tool_needs_a_command(self) -> None:
        _, skills = self.make()
        with mock.patch.dict(os.environ, {"BREAKPOINT_MCP_SERVER": ""}):
            result = skills.run("mcp_tool", {"tool": "echo"})
        self.assertFalse(result.ok)
        self.assertIn("command", result.summary)

    def test_browser_fetch_renders_and_gates_the_url(self) -> None:
        fetcher = FakeBrowser()
        officer, skills = self.make(browser_fetcher=fetcher)

        result = skills.run("browser_fetch", {"path": "/home"})

        self.assertIsInstance(result, SkillResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["html"], "<html>hi</html>")
        self.assertEqual(officer.seen, ["https://agent.example/home"])
        self.assertEqual(fetcher.calls[0][0], "https://agent.example/home")
        self.assertEqual(result.evidence["kind"], "browser")

    def test_browser_fetch_reports_errors(self) -> None:
        fetcher = FakeBrowser(error=ValueError("bad url"))
        _, skills = self.make(browser_fetcher=fetcher)

        result = skills.run(
            "browser_fetch", {"url": "https://agent.example/"}
        )

        self.assertIsInstance(result, SkillResult)
        self.assertFalse(result.ok)
        self.assertIn("bad url", result.summary)

    def test_capture_list_reads_filters_and_limits(self) -> None:
        _, skills = self.make(capture_reader=fake_reader(CAPTURES))

        result = skills.run("capture_list", {"limit": 2})

        self.assertIsInstance(result, SkillResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 3)
        self.assertEqual(result.data["returned"], 2)
        self.assertEqual(
            result.data["records"][-1]["url"],
            "https://other.example.test/x",
        )
        self.assertEqual(result.evidence["kind"], "capture")

        filtered = skills.run(
            "capture_list", {"url_contains": "api.example", "limit": 10}
        )
        self.assertEqual(filtered.data["count"], 2)
        self.assertEqual(filtered.data["returned"], 2)

    def test_capture_list_empty_is_ok(self) -> None:
        _, skills = self.make(capture_reader=fake_reader([]))

        result = skills.run("capture_list", {})

        self.assertIsInstance(result, SkillResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["count"], 0)
        self.assertEqual(result.summary, "no capture records")

    def test_capture_list_reader_error(self) -> None:
        def boom(path):
            raise OSError("no file")

        _, skills = self.make(capture_reader=boom)

        result = skills.run("capture_list", {})

        self.assertIsInstance(result, SkillResult)
        self.assertFalse(result.ok)
        self.assertIn("no file", result.summary)


if __name__ == "__main__":
    unittest.main()
