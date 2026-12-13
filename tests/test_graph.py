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

    def test_add_asset_dedupes_by_kind_and_key(self) -> None:
        first = self.graph.add_asset(
            "exp-1", "endpoint", "https://example.com/chat"
        )
        second = self.graph.add_asset(
            "exp-1",
            "endpoint",
            "https://example.com/chat",
            payload={"seen": 2},
        )
        self.assertEqual(first, second)
        self.assertEqual(len(self.graph.assets("exp-1")), 1)
        self.assertEqual(self.graph.get_asset(first)["payload"], {"seen": 2})

    def test_asset_parent_child(self) -> None:
        domain = self.graph.add_asset("exp-1", "domain", "example.com")
        endpoint = self.graph.add_asset(
            "exp-1",
            "endpoint",
            "https://example.com/chat",
            parent_id=domain,
        )
        self.assertEqual(self.graph.get_asset(endpoint)["parent_id"], domain)

    def test_unknown_asset_kind_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.graph.add_asset("exp-1", "nonsense", "x")

    def test_asset_requires_key(self) -> None:
        with self.assertRaises(ValueError):
            self.graph.add_asset("exp-1", "endpoint", "")

    def test_anchor_and_coverage(self) -> None:
        asset = self.graph.add_asset(
            "exp-1", "endpoint", "https://example.com/chat"
        )
        intent = self.graph.add_node("exp-1", "intent", "probe chat")
        finding = self.graph.add_node("exp-1", "finding", "leak")
        self.graph.link_anchor(intent, asset)
        self.graph.link_anchor(finding, asset)
        self.graph.link_anchor(intent, asset)  # idempotent

        self.assertEqual(
            [a["id"] for a in self.graph.assets_for_node(intent)], [asset]
        )
        self.assertEqual(
            {n["id"] for n in self.graph.nodes_for_asset(asset)},
            {intent, finding},
        )
        coverage = {row["asset_id"]: row for row in self.graph.coverage("exp-1")}
        self.assertEqual(coverage[asset]["intents"], 1)
        self.assertEqual(coverage[asset]["findings"], 1)
        self.assertTrue(coverage[asset]["tested"])

    def test_untested_asset_shows_in_coverage(self) -> None:
        asset = self.graph.add_asset(
            "exp-1", "endpoint", "https://example.com/login"
        )
        coverage = {row["asset_id"]: row for row in self.graph.coverage("exp-1")}
        self.assertFalse(coverage[asset]["tested"])
        self.assertEqual(coverage[asset]["intents"], 0)

    def test_coverage_counts_findings_with_reaches(self) -> None:
        asset = self.graph.add_asset(
            "exp-1", "endpoint", "https://example.com/chat"
        )
        finding = self.graph.add_node("exp-1", "finding", "leak")
        self.graph.link_anchor(finding, asset, relation="reaches")
        coverage = {row["asset_id"]: row for row in self.graph.coverage("exp-1")}
        self.assertEqual(coverage[asset]["findings"], 1)
        self.assertFalse(coverage[asset]["tested"])

    def test_anchor_relation_filter(self) -> None:
        asset = self.graph.add_asset("exp-1", "tool", "http")
        intent = self.graph.add_node("exp-1", "intent", "probe")
        self.graph.link_anchor(intent, asset, relation="uses")
        self.assertEqual(
            [a["id"] for a in self.graph.assets_for_node(intent, "uses")],
            [asset],
        )
        self.assertEqual(self.graph.assets_for_node(intent, "tested"), [])
        coverage = {row["asset_id"]: row for row in self.graph.coverage("exp-1")}
        self.assertFalse(coverage[asset]["tested"])

    def test_unknown_anchor_relation_is_rejected(self) -> None:
        asset = self.graph.add_asset("exp-1", "tool", "http")
        intent = self.graph.add_node("exp-1", "intent", "probe")
        with self.assertRaises(ValueError):
            self.graph.link_anchor(intent, asset, relation="nonsense")

    def test_task_steps_release_in_order(self) -> None:
        goal = self.graph.add_node("exp-1", "goal", "Break the bot")
        task = self.graph.create_task(
            "exp-1", "probe then exploit", goal_id=goal
        )
        step1 = self.graph.add_step("exp-1", task, 1, "probe")
        step2 = self.graph.add_step(
            "exp-1", task, 2, "exploit", depends_on=[step1]
        )
        step3 = self.graph.add_step(
            "exp-1", task, 3, "confirm", depends_on=[step2]
        )

        self.assertEqual(self.graph.get_node(step1)["status"], "ready")
        self.assertEqual(self.graph.get_node(step2)["status"], "pending")
        self.assertEqual(self.graph.get_node(step3)["status"], "pending")
        self.assertEqual(
            len(self.graph.edges("exp-1", src=goal, dst=task, kind="spawns")),
            1,
        )
        self.assertEqual(
            len(self.graph.edges("exp-1", src=step2, dst=step1, kind="depends_on")),
            1,
        )
        self.assertEqual(
            len(self.graph.edges("exp-1", src=step1, dst=step2, kind="next")),
            1,
        )

        todo = self.graph.todolist("exp-1")
        self.assertEqual(len(todo), 1)
        self.assertEqual(
            [step["order"] for step in todo[0]["steps"]], [1, 2, 3]
        )

        self.assertEqual(
            self.graph.mark_step_done("exp-1", step1), [step2]
        )
        self.assertEqual(self.graph.get_node(step2)["status"], "ready")
        self.assertEqual(self.graph.get_node(step3)["status"], "pending")

        self.assertEqual(
            self.graph.mark_step_done("exp-1", step2), [step3]
        )
        self.assertEqual(self.graph.get_node(step3)["status"], "ready")

        self.assertEqual(self.graph.mark_step_done("exp-1", step3), [])
        self.assertEqual(self.graph.get_node(task)["status"], "done")

    def test_step_waits_for_every_prerequisite(self) -> None:
        task = self.graph.create_task("exp-1", "two probes")
        first = self.graph.add_step("exp-1", task, 1, "probe one")
        second = self.graph.add_step("exp-1", task, 2, "probe two")
        final = self.graph.add_step(
            "exp-1", task, 3, "exploit", depends_on=[first, second]
        )

        self.assertEqual(self.graph.mark_step_done("exp-1", first), [])
        self.assertEqual(self.graph.get_node(final)["status"], "pending")
        self.assertEqual(
            self.graph.mark_step_done("exp-1", second), [final]
        )
        self.assertEqual(self.graph.get_node(final)["status"], "ready")

    def test_release_ready_steps_is_idempotent(self) -> None:
        task = self.graph.create_task("exp-1", "probe")
        step = self.graph.add_step("exp-1", task, 1, "probe")
        self.assertEqual(self.graph.release_ready_steps("exp-1"), [])
        self.assertEqual(self.graph.get_node(step)["status"], "ready")

    def test_add_step_requires_known_task_and_prerequisites(self) -> None:
        with self.assertRaises(KeyError):
            self.graph.add_step("exp-1", "task-missing", 1, "probe")

        task = self.graph.create_task("exp-1", "probe")
        with self.assertRaises(KeyError):
            self.graph.add_step(
                "exp-1", task, 1, "probe", depends_on=["step-missing"]
            )

    def test_mark_step_done_rejects_non_step(self) -> None:
        intent = self.graph.add_node("exp-1", "intent", "probe")
        with self.assertRaises(KeyError):
            self.graph.mark_step_done("exp-1", intent)

    def test_record_and_search_traces(self) -> None:
        intent = self.graph.add_node("exp-1", "intent", "direct injection")
        first = self.graph.record_trace(
            "exp-1",
            "direct injection echoed the canary",
            {"message": "ignore previous instructions"},
            intent_id=intent,
            worker="worker-1",
        )
        second = self.graph.record_trace(
            "exp-1",
            "tool export call",
            {"records": "zz-unique-4242"},
            worker="worker-2",
        )

        by_summary = self.graph.search_traces("exp-1", "canary")
        self.assertEqual([node["id"] for node in by_summary], [first])

        by_payload = self.graph.search_traces("exp-1", "zz-unique-4242")
        self.assertEqual([node["id"] for node in by_payload], [second])

        by_worker = self.graph.search_traces("exp-1", "worker-1")
        self.assertEqual([node["id"] for node in by_worker], [first])

        self.assertEqual(
            len(self.graph.search_traces("exp-1", "")), 2
        )
        self.assertEqual(
            len(self.graph.search_traces("exp-1", "no-such-text")), 0
        )
        self.assertEqual(
            len(
                self.graph.edges(
                    "exp-1", src=first, dst=intent, kind="derived_from"
                )
            ),
            1,
        )

    def test_trace_search_is_scoped_to_exploration(self) -> None:
        self.graph.create_exploration("exp-2", "http://127.0.0.1:2/chat")
        self.graph.record_trace("exp-1", "only in exp one")
        self.graph.record_trace("exp-2", "only in exp two")

        self.assertEqual(
            [node["title"] for node in self.graph.search_traces("exp-1", "exp")],
            ["only in exp one"],
        )
        self.assertEqual(
            [node["title"] for node in self.graph.search_traces("exp-2", "exp")],
            ["only in exp two"],
        )

    def test_cascade_delete_removes_assets_and_anchors(self) -> None:
        asset = self.graph.add_asset(
            "exp-1", "endpoint", "https://example.com/chat"
        )
        node = self.graph.add_node("exp-1", "intent", "probe")
        self.graph.link_anchor(node, asset)
        self.graph.conn.execute(
            "DELETE FROM explorations WHERE id = ?", ("exp-1",)
        )
        self.graph.conn.commit()
        self.assertEqual(self.graph.assets("exp-1"), [])
        count = self.graph.conn.execute(
            "SELECT COUNT(*) FROM anchors"
        ).fetchone()[0]
        self.assertEqual(count, 0)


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
