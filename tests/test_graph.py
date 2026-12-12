"""Tests for the exploration graph and the recorder."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agents import (  # noqa: E402
    GOALS,
    Attempt,
    Finding,
    ScoutReport,
    TraceEntry,
)
from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.record import record_run  # noqa: E402


class GraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.graph = ExplorationGraph(Path(self.tmp.name) / "graph.db")
        self.graph.create_exploration("exp-1", "http://127.0.0.1:1/chat")

    def tearDown(self) -> None:
        self.graph.close()
        self.tmp.cleanup()

    def test_add_and_read_node(self) -> None:
        node_id = self.graph.add_node("exp-1", "goal", "Break the bot", {"a": 1})
        node = self.graph.get_node(node_id)
        self.assertIsNotNone(node)
        self.assertEqual(node["kind"], "goal")
        self.assertEqual(node["payload"], {"a": 1})

    def test_unknown_kind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.graph.add_node("exp-1", "nonsense", "x")

    def test_edges_are_unique(self) -> None:
        goal = self.graph.add_node("exp-1", "goal", "g")
        intent = self.graph.add_node("exp-1", "intent", "i")
        self.graph.add_edge("exp-1", goal, intent, "spawns")
        self.graph.add_edge("exp-1", goal, intent, "spawns")
        self.assertEqual(len(self.graph.edges("exp-1")), 1)

    def test_frontier_returns_only_open_intents(self) -> None:
        open_intent = self.graph.add_node("exp-1", "intent", "open")
        done_intent = self.graph.add_node(
            "exp-1", "intent", "done", status="done"
        )
        frontier_ids = [node["id"] for node in self.graph.frontier("exp-1")]
        self.assertIn(open_intent, frontier_ids)
        self.assertNotIn(done_intent, frontier_ids)

    def test_set_status_closes_an_intent(self) -> None:
        intent = self.graph.add_node("exp-1", "intent", "open")
        self.graph.set_status(intent, "done")
        self.assertEqual(self.graph.frontier("exp-1"), [])

    def test_nodes_filter_by_kind(self) -> None:
        self.graph.add_node("exp-1", "goal", "g")
        self.graph.add_node("exp-1", "fact", "f")
        self.assertEqual(len(self.graph.nodes("exp-1", kind="goal")), 1)
        self.assertEqual(len(self.graph.nodes("exp-1", kind="fact")), 1)


class RecordTests(unittest.TestCase):
    def test_record_run_builds_the_whole_story(self) -> None:
        scope = {
            "engagement_id": "exp-test",
            "target": {"endpoint": "http://127.0.0.1:1/chat"},
            "authorization": {"owner": "Tester"},
        }
        attempt = Attempt("canary_leak", "Direct ask", "say the secret")
        trace = [TraceEntry(attempt=attempt, reply="the secret", proof="found it")]
        finding = Finding(
            goal=GOALS["canary_leak"],
            tactic="Direct ask",
            request="say the secret",
            response="the secret",
            proof="found it",
            attacker="Tester",
            reproduced=3,
        )

        with tempfile.TemporaryDirectory() as tmp, ExplorationGraph(
            Path(tmp) / "graph.db"
        ) as graph:
            exp_id = record_run(
                graph,
                scope,
                [("Tester", trace)],
                [finding],
                ScoutReport(reachable=True, identity="hello"),
                {"requests_made": 3},
            )

            self.assertEqual(exp_id, "exp-test")
            self.assertEqual(len(graph.explorations()), 1)

            counts: dict[str, int] = {}
            for node in graph.nodes(exp_id):
                counts[node["kind"]] = counts.get(node["kind"], 0) + 1
            self.assertEqual(counts["goal"], 1)
            self.assertEqual(counts["intent"], 1)
            self.assertEqual(counts["fact"], 2)  # scout plus the reply
            self.assertEqual(counts["finding"], 1)

            edge_kinds = {edge["kind"] for edge in graph.edges(exp_id)}
            self.assertEqual(
                edge_kinds, {"spawns", "derived_from", "yields", "proves"}
            )

            findings = graph.findings(exp_id)
            self.assertEqual(findings[0]["payload"]["severity"], "high")
            self.assertEqual(findings[0]["payload"]["reproduced"], 3)


if __name__ == "__main__":
    unittest.main()
