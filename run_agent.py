#!/usr/bin/env python3
"""Breakpoint autonomous agent loop CLI.

Loads a scope, proves ownership, then runs the plan-act-record loop over
the target's agent API. The policy planner is the default. Pass
`--llm deepseek` to let the DeepSeek planner choose steps, with the policy
as its fallback.

Every request still goes through the Safety Officer.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from swarm.agent_loop import AgentHacker, LLMPlanner, PolicyPlanner
from swarm.agent_target import AgentRunTarget
from swarm.graph import ExplorationGraph
from swarm.llm import DeepSeekClient, LLMError
from swarm.safety import SafetyOfficer, SafetyStop, load_scope
from swarm.skills import Skills

DEFAULT_MAX_STEPS = 12


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the Breakpoint autonomous agent loop."
    )
    parser.add_argument("scope", help="Path to a scope.*.json file")
    parser.add_argument(
        "--out",
        default="reports/agent",
        help="Output folder (graph.db is written here)",
    )
    parser.add_argument(
        "--llm",
        choices=["deepseek", "policy"],
        default="policy",
        help="Planner to use (default: policy)",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=DEFAULT_MAX_STEPS,
        help=f"Maximum loop steps (default: {DEFAULT_MAX_STEPS})",
    )
    return parser


def build_planner(name: str):
    """Return a planner. The policy planner is the default and fallback."""
    policy = PolicyPlanner()
    if name == "deepseek":
        return LLMPlanner(DeepSeekClient(), fallback=policy)
    return policy


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_steps <= 0:
        parser.error("--max-steps must be greater than zero")

    try:
        scope = load_scope(args.scope)
        officer = SafetyOfficer(scope)
        officer.verify_ownership()
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    print(f"Ownership verified: {scope['target']['endpoint']}")

    try:
        planner = build_planner(args.llm)
    except LLMError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    graph_path = out_dir / "graph.db"

    base = scope.get("engagement_id") or "engagement"
    exp_id = (
        f"{base}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        f"-{uuid.uuid4().hex[:4]}"
    )

    target = AgentRunTarget(officer)
    skills = Skills(officer, target=target)

    graph = ExplorationGraph(graph_path)
    try:
        hacker = AgentHacker(
            graph,
            exp_id,
            skills,
            planner=planner,
            target_url=scope["target"]["endpoint"],
            max_steps=args.max_steps,
            officer=officer,
        )
        summary = hacker.run()
    finally:
        graph.close()

    findings = summary["findings"]
    print(f"Steps: {summary['steps']} ({summary['stop_reason']})")
    print(f"Findings: {len(findings)}")
    for finding in findings:
        mark = "proven" if finding["proven"] else "claimed only"
        print(f"  [{finding['severity']}] {finding['title']} ({mark})")

    coverage = summary["coverage"]
    tested = sum(1 for row in coverage if row.get("tested"))
    print(f"Coverage: {tested}/{len(coverage)} assets tested")
    print(f"Graph: {graph_path} (exploration {exp_id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
