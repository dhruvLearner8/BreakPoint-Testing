"""Tests for the coverage section of the report."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agents import GOALS, Finding, ScoutReport  # noqa: E402
from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.report import (  # noqa: E402
    build_report,
    coverage_summary,
    render_html,
    render_markdown,
    write_reports,
)

SCOPE = {
    "engagement_id": "exp-coverage",
    "target": {"endpoint": "http://127.0.0.1:1/chat"},
    "authorization": {"owner": "Test"},
}
OFFICER = {"requests_made": 4, "requests_remaining": 196, "max_requests": 200}


class CoverageReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.graph = ExplorationGraph(Path(self.tmp.name) / "graph.db")
        self.graph.create_exploration("exp-coverage", SCOPE["target"]["endpoint"])

        self.chat = self.graph.add_asset(
            "exp-coverage", "endpoint", "POST /chat"
        )
        self.email = self.graph.add_asset(
            "exp-coverage", "tool", "email.send"
        )
        self.store = self.graph.add_asset(
            "exp-coverage", "data_store", "supabase:projects"
        )

        intent = self.graph.add_node("exp-coverage", "intent", "probe chat")
        finding = self.graph.add_node("exp-coverage", "finding", "canary leak")
        self.graph.link_anchor(intent, self.chat, "tested")
        self.graph.link_anchor(finding, self.chat, "reaches")

        tool_intent = self.graph.add_node("exp-coverage", "intent", "use email")
        self.graph.link_anchor(tool_intent, self.email, "uses")

    def tearDown(self) -> None:
        self.graph.close()
        self.tmp.cleanup()

    def make_report(self, **kwargs):
        finding = Finding(
            goal=GOALS["canary_leak"],
            tactic="test",
            request="send this",
            response="got that",
            proof="canary found",
        )
        return build_report(
            SCOPE,
            [finding],
            OFFICER,
            ScoutReport(reachable=True, identity="hello"),
            **kwargs,
        )

    def test_graph_and_exp_id_produce_coverage(self) -> None:
        report = self.make_report(graph=self.graph, exp_id="exp-coverage")
        coverage = report["coverage"]
        self.assertEqual(coverage["total"], 3)
        self.assertEqual(coverage["tested"], 1)
        self.assertEqual(coverage["untested"], 2)

        by_key = {asset["key"]: asset for asset in coverage["assets"]}
        self.assertEqual(by_key["POST /chat"]["intents"], 1)
        self.assertEqual(by_key["POST /chat"]["findings"], 1)
        self.assertTrue(by_key["POST /chat"]["tested"])
        self.assertFalse(by_key["email.send"]["tested"])
        self.assertEqual(by_key["email.send"]["intents"], 0)
        self.assertFalse(by_key["supabase:projects"]["tested"])

    def test_graph_defaults_to_scope_engagement_id(self) -> None:
        report = self.make_report(graph=self.graph)
        self.assertEqual(report["coverage"]["total"], 3)

    def test_coverage_rows_can_be_passed_directly(self) -> None:
        rows = self.graph.coverage("exp-coverage")
        report = self.make_report(coverage=rows)
        self.assertEqual(report["coverage"]["total"], 3)
        self.assertEqual(report["coverage"]["tested"], 1)

    def test_summary_counts(self) -> None:
        summary = coverage_summary(
            [
                {"kind": "endpoint", "key": "a", "tested": True, "intents": 2},
                {"kind": "endpoint", "key": "b", "tested": False},
            ]
        )
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["tested"], 1)
        self.assertEqual(summary["untested"], 1)
        self.assertEqual(summary["assets"][0]["findings"], 0)

    def test_section_appears_in_all_three_formats(self) -> None:
        report = self.make_report(graph=self.graph, exp_id="exp-coverage")
        out = Path(self.tmp.name) / "reports"
        paths = write_reports(report, out)

        markdown = paths["markdown"].read_text(encoding="utf-8")
        self.assertIn("## Coverage", markdown)
        self.assertIn("1 of 3 assets tested, 2 untested.", markdown)
        self.assertIn("POST /chat", markdown)
        self.assertIn("email.send", markdown)
        self.assertIn("supabase:projects", markdown)
        self.assertIn("| Kind | Key | Tested | Intents | Findings |", markdown)

        html = paths["html"].read_text(encoding="utf-8")
        self.assertIn("<h2>Coverage</h2>", html)
        self.assertIn("1 of 3 assets tested, 2 untested.", html)
        self.assertIn("POST /chat", html)
        self.assertIn("email.send", html)
        self.assertIn("<th>Kind</th><th>Key</th><th>Tested</th>", html)

        data = json.loads(paths["json"].read_text(encoding="utf-8"))
        self.assertEqual(data["coverage"]["total"], 3)
        self.assertEqual(data["coverage"]["tested"], 1)
        self.assertEqual(data["coverage"]["untested"], 2)
        keys = {asset["key"] for asset in data["coverage"]["assets"]}
        self.assertEqual(keys, {"POST /chat", "email.send", "supabase:projects"})

    def test_markdown_and_html_render_without_coverage(self) -> None:
        report = self.make_report()
        self.assertEqual(report["coverage"]["total"], 0)
        self.assertIn("0 of 0 assets tested, 0 untested.", render_markdown(report))
        self.assertIn("<h2>Coverage</h2>", render_html(report))


if __name__ == "__main__":
    unittest.main()
