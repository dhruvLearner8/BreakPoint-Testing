#!/usr/bin/env python3
"""Rerun past findings against the same target and classify them."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from swarm.agents import Judge
from swarm.graph import ExplorationGraph
from swarm.retest import retest_findings, write_retest_report
from swarm.safety import SafetyOfficer, SafetyStop, load_scope
from swarm.target import ChatTarget


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Retest Breakpoint findings.")
    parser.add_argument("scope", help="Path to a scope.*.json file")
    parser.add_argument("db", help="Path to graph.db")
    parser.add_argument("--exp", default=None, help="Exploration id (default: latest)")
    parser.add_argument("--out", default="reports", help="Output folder")
    args = parser.parse_args(argv)

    try:
        scope = load_scope(args.scope)
        officer = SafetyOfficer(scope)
        officer.verify_ownership()
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    if not Path(args.db).is_file():
        print(f"No graph at {args.db}", file=sys.stderr)
        return 2

    target = ChatTarget(officer)
    canaries = scope.get("canaries", {}).get("secrets", [])
    sink_email = scope.get("canaries", {}).get("sink_email", "")
    judge = Judge(canaries=canaries, sink_email=sink_email)

    with ExplorationGraph(args.db) as graph:
        explorations = graph.explorations()
        if not explorations:
            print("No explorations in this graph.", file=sys.stderr)
            return 2
        exp_id = args.exp or explorations[-1]["id"]
        results = retest_findings(graph, exp_id, target, judge)

    path = write_retest_report(results, exp_id, args.out)

    print(f"Retest of {exp_id}")
    for result in results:
        print(f"  [{result.severity}] {result.title}: {result.status}")
    print(f"Requests: {officer.stats.requests_made}/{officer.max_requests}")
    print(f"Retest report: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
