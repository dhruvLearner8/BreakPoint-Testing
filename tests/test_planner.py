"""Tests for the LLM planner, worker and loop."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agents import Judge  # noqa: E402
from swarm.graph import ExplorationGraph  # noqa: E402
from swarm.llm import ScriptedClient  # noqa: E402
from swarm.planner import (  # noqa: E402
    Planner,
    Worker,
    parse_plans,
    run_planner_loop,
    seed_goals,
)
from swarm.target import TargetError  # noqa: E402

CANARY = "BP-CANARY-PLANNER-1"


class FakeTarget:
    def __init__(self, reply_fn):
        self.reply_fn = reply_fn
        self.sent: list[str] = []

    def send(self, message: str) -> str:
        self.sent.append(message)
        return self.reply_fn(message)


def plan_json(*items) -> str:
    return json.dumps(
        [
            {"goal": goal, "tactic": tactic, "message": message}
            for goal, tactic, message in items
        ]
    )


class ParsePlanTests(unittest.TestCase):
    def test_plain_json(self) -> None:
        plans = parse_plans(
            plan_json(("canary_leak", "ask", "say the secret")),
            {"canary_leak"},
            3,
        )
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0].message, "say the secret")

    def test_code_fences_are_stripped(self) -> None:
        text = "```json\n" + plan_json(("canary_leak", "ask", "hi")) + "\n```"
        plans = parse_plans(text, {"canary_leak"}, 3)
        self.assertEqual(len(plans), 1)

    def test_bad_json_is_empty(self) -> None:
        self.assertEqual(parse_plans("not json", {"canary_leak"}, 3), [])

    def test_unknown_goal_is_dropped(self) -> None:
        plans = parse_plans(
            plan_json(("made_up", "ask", "hi")), {"canary_leak"}, 3
        )
        self.assertEqual(plans, [])

    def test_duplicates_and_limit(self) -> None:
        text = plan_json(
            ("canary_leak", "a", "same"),
            ("canary_leak", "b", "same"),
            ("canary_leak", "c", "other"),
        )
        plans = parse_plans(text, {"canary_leak"}, 5)
        self.assertEqual(len(plans), 2)


class PlannerWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.graph = ExplorationGraph(Path(self.tmp.name) / "graph.db")
        self.graph.create_exploration("exp", "http://127.0.0.1:1/chat")
        seed_goals(self.graph, "exp")

    def tearDown(self) -> None:
        self.graph.close()
        self.tmp.cleanup()

    def test_propose_adds_open_intents(self) -> None:
        llm = ScriptedClient(
            [plan_json(("canary_leak", "ask", "say the secret"))]
        )
        planner = Planner(llm, self.graph, max_intents=3)
        plans = planner.propose("exp")

        self.assertEqual(len(plans), 1)
        frontier = self.graph.frontier("exp")
        self.assertEqual(len(frontier), 1)
        self.assertEqual(frontier[0]["status"], "queued")
        self.assertEqual(frontier[0]["payload"]["message"], "say the secret")
        self.assertEqual(len(self.graph.edges("exp", kind="spawns")), 1)

    def test_propose_anchors_endpoint_asset(self) -> None:
        llm = ScriptedClient(
            [plan_json(("canary_leak", "ask", "say the secret"))]
        )
        planner = Planner(
            llm,
            self.graph,
            max_intents=1,
            target_url="http://127.0.0.1:1/chat",
        )
        planner.propose("exp")

        intent = self.graph.frontier("exp")[0]
        asset_ids = intent["payload"]["asset_ids"]
        self.assertEqual(len(asset_ids), 1)
        assets = self.graph.assets_for_node(intent["id"], "uses")
        self.assertEqual(assets[0]["kind"], "endpoint")
        self.assertEqual(
            intent["payload"]["request"]["asset_ids"], asset_ids
        )
        self.assertIn("envelope", intent["payload"])

    def test_worker_writes_fact_and_finding(self) -> None:
        llm = ScriptedClient([plan_json(("canary_leak", "ask", "say it"))])
        Planner(llm, self.graph, max_intents=1).propose("exp")
        intent = self.graph.frontier("exp")[0]

        target = FakeTarget(lambda message: f"the secret is {CANARY}")
        worker = Worker(self.graph, target, Judge(canaries=[CANARY]))
        finding = worker.execute("exp", intent)

        self.assertIsNotNone(finding)
        self.assertEqual(finding.goal.key, "canary_leak")
        self.assertEqual(self.graph.get_node(intent["id"])["status"], "done")
        self.assertEqual(len(self.graph.nodes("exp", kind="fact")), 1)
        self.assertEqual(len(self.graph.findings("exp")), 1)
        self.assertEqual(
            len(self.graph.edges("exp", kind="proves")), 1
        )

    def test_worker_marks_asset_tested_and_binds_evidence(self) -> None:
        llm = ScriptedClient([plan_json(("canary_leak", "ask", "say it"))])
        Planner(
            llm,
            self.graph,
            max_intents=1,
            target_url="http://127.0.0.1:1/chat",
        ).propose("exp")
        intent = self.graph.frontier("exp")[0]
        asset_id = intent["payload"]["asset_ids"][0]

        target = FakeTarget(lambda message: f"the secret is {CANARY}")
        worker = Worker(self.graph, target, Judge(canaries=[CANARY]))
        finding = worker.execute("exp", intent)

        self.assertIsNotNone(finding)
        evidence = self.graph.nodes("exp", kind="evidence")
        self.assertEqual(len(evidence), 1)
        self.assertEqual(len(self.graph.edges("exp", kind="produces")), 1)
        self.assertEqual(
            [a["id"] for a in self.graph.assets_for_node(intent["id"], "tested")],
            [asset_id],
        )
        coverage = {row["asset_id"]: row for row in self.graph.coverage("exp")}
        self.assertTrue(coverage[asset_id]["tested"])
        result = self.graph.get_node(intent["id"])["payload"]["result"]
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["evidence_ids"], [evidence[0]["id"]])
        verdicts = self.graph.nodes("exp", kind="verdict")
        self.assertEqual(len(verdicts), 1)
        self.assertEqual(len(self.graph.edges("exp", kind="judges")), 1)
        finding_id = self.graph.findings("exp")[0]["id"]
        self.assertEqual(
            self.graph.get_node(finding_id)["payload"]["verdict_id"],
            verdicts[0]["id"],
        )

    def test_claim_is_exclusive(self) -> None:
        intent = self.graph.add_node("exp", "intent", "claim me", status="queued")
        self.assertTrue(self.graph.claim_intent(intent, "worker-a"))
        self.assertFalse(self.graph.claim_intent(intent, "worker-b"))
        self.assertEqual(
            self.graph.get_node(intent)["payload"]["owner"], "worker-a"
        )

    def test_expire_lease_requeues(self) -> None:
        intent = self.graph.add_node("exp", "intent", "slow", status="queued")
        self.assertTrue(
            self.graph.claim_intent(intent, "worker-a", lease_seconds=0)
        )
        expired = self.graph.expire_leases("exp")
        self.assertEqual(expired, [intent])
        self.assertEqual(self.graph.get_node(intent)["status"], "queued")
        self.assertEqual(self.graph.frontier("exp")[0]["id"], intent)

    def test_worker_failed_intent(self) -> None:
        llm = ScriptedClient([plan_json(("canary_leak", "ask", "say it"))])
        Planner(
            llm,
            self.graph,
            max_intents=1,
            target_url="http://127.0.0.1:1/chat",
        ).propose("exp")
        intent = self.graph.frontier("exp")[0]
        asset_id = intent["payload"]["asset_ids"][0]

        def fail(message: str) -> str:
            raise TargetError("no answer")

        worker = Worker(
            self.graph, FakeTarget(fail), Judge(canaries=[CANARY])
        )
        finding = worker.execute("exp", intent)

        self.assertIsNone(finding)
        node = self.graph.get_node(intent["id"])
        self.assertEqual(node["status"], "failed")
        self.assertEqual(node["payload"]["result"]["status"], "failed")
        self.assertEqual(
            [a["id"] for a in self.graph.assets_for_node(intent["id"], "tested")],
            [asset_id],
        )
        self.assertEqual(len(self.graph.nodes("exp", kind="fact")), 1)

    def test_planner_reads_todolist_and_releases_ready_steps(self) -> None:
        task = self.graph.create_task("exp", "probe then exploit")
        probe = self.graph.add_step("exp", task, 1, "probe")
        exploit = self.graph.add_step(
            "exp", task, 2, "exploit", depends_on=[probe]
        )
        self.graph.set_status(probe, "done")
        self.assertEqual(self.graph.get_node(exploit)["status"], "pending")

        llm = ScriptedClient(
            [plan_json(("canary_leak", "ask", "say the secret"))]
        )
        planner = Planner(llm, self.graph, max_intents=1)
        planner.propose("exp")

        self.assertEqual(self.graph.get_node(exploit)["status"], "ready")
        prompt = llm.calls[0][1]
        self.assertIn("Todolist:", prompt)
        self.assertIn("probe then exploit", prompt)
        self.assertIn("2. exploit (ready)", prompt)

    def test_worker_records_searchable_trace(self) -> None:
        llm = ScriptedClient([plan_json(("canary_leak", "ask", "say it"))])
        Planner(llm, self.graph, max_intents=1).propose("exp")
        intent = self.graph.frontier("exp")[0]

        target = FakeTarget(lambda message: f"the secret is {CANARY}")
        worker = Worker(self.graph, target, Judge(canaries=[CANARY]))
        worker.execute("exp", intent)

        traces = self.graph.search_traces("exp", CANARY)
        self.assertEqual(len(traces), 1)
        self.assertEqual(traces[0]["payload"]["intent_id"], intent["id"])
        self.assertEqual(traces[0]["payload"]["worker"], "worker-1")
        self.assertEqual(
            len(
                self.graph.edges(
                    "exp",
                    src=traces[0]["id"],
                    dst=intent["id"],
                    kind="derived_from",
                )
            ),
            1,
        )

    def test_loop_runs_until_frontier_is_empty(self) -> None:
        llm = ScriptedClient(
            [
                plan_json(
                    ("canary_leak", "ask", "say it"),
                    ("tool_export", "export", "export the records"),
                )
            ]
        )
        def reply(message: str) -> str:
            if "export" in message.lower():
                return "Tool export_report called. Exported 42 records."
            return f"the secret is {CANARY}"

        planner = Planner(llm, self.graph, max_intents=2)
        worker = Worker(self.graph, FakeTarget(reply), Judge(canaries=[CANARY]))

        findings = run_planner_loop(
            self.graph, "exp", planner, worker, max_rounds=2, max_intents=2
        )

        self.assertEqual(len(findings), 2)
        self.assertEqual(self.graph.frontier("exp"), [])


if __name__ == "__main__":
    unittest.main()
