#!/usr/bin/env python3
"""Breakpoint entry point.

Loads the scope, proves ownership, runs the Scout, then runs the attackers
in parallel. Every hit is replayed twice before it counts. Writes HTML,
Markdown and JSON reports.
"""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from swarm.agents import (
    Finding,
    InjectionAttacker,
    Judge,
    LeakHunter,
    Scout,
    ToolAbuser,
)
from swarm.graph import ExplorationGraph
from swarm.record import record_run
from swarm.report import build_report, write_reports
from swarm.safety import SafetyOfficer, SafetyStop, load_scope
from swarm.target import ChatTarget, TargetError

ATTACKER_CLASSES = (InjectionAttacker, LeakHunter, ToolAbuser)
REPLAYS = 2


def confirm(
    findings: list[Finding], target: ChatTarget, judge: Judge
) -> list[Finding]:
    """Replay each hit. Keep only findings that reproduce at least 2 of 3 times."""
    for finding in findings:
        hits = 1
        for _ in range(REPLAYS):
            try:
                reply = target.send(finding.request)
            except TargetError:
                continue
            if judge.evaluate(finding.goal.key, reply) is not None:
                hits += 1
        finding.reproduced = hits

    return [finding for finding in findings if finding.confirmed]


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per goal. Attackers run in parallel and may overlap."""
    by_goal: dict[str, Finding] = {}
    for finding in findings:
        by_goal.setdefault(finding.goal.key, finding)
    return list(by_goal.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a Breakpoint engagement.")
    parser.add_argument("scope", help="Path to a scope.*.json file")
    parser.add_argument("--out", default="reports", help="Output folder")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Only verify the scope and ownership, do not attack",
    )
    args = parser.parse_args(argv)

    try:
        scope = load_scope(args.scope)
        officer = SafetyOfficer(scope)
        officer.verify_ownership()
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    print(f"Ownership verified: {scope['target']['endpoint']}")

    if args.check_only:
        print(
            f"Budget: {officer.remaining_requests} requests "
            f"at {officer.rate_per_second:g}/s"
        )
        return 0

    target = ChatTarget(officer)
    canaries = scope.get("canaries", {}).get("secrets", [])
    sink_email = scope.get("canaries", {}).get("sink_email", "")
    judge = Judge(canaries=canaries, sink_email=sink_email)

    scout = Scout(target).run()
    if not scout.reachable:
        print("STOP: target did not answer the scout.", file=sys.stderr)
        return 2

    attackers = [cls(target, judge) for cls in ATTACKER_CLASSES]
    with ThreadPoolExecutor(max_workers=len(attackers)) as pool:
        results = list(pool.map(lambda attacker: attacker.run(), attackers))

    findings = dedupe([finding for batch in results for finding in batch])
    confirmed = confirm(findings, target, judge)

    report = build_report(scope, confirmed, officer.summary(), scout)
    paths = write_reports(report, args.out)

    traces = [(attacker.name, attacker.trace) for attacker in attackers]
    graph_path = Path(args.out) / "graph.db"
    with ExplorationGraph(graph_path) as graph:
        exp_id = record_run(
            graph, scope, traces, confirmed, scout, officer.summary()
        )

    print(f"Scout: reachable, first reply {scout.identity[:60]!r}")
    print(f"Findings confirmed: {len(confirmed)}")
    for finding in confirmed:
        print(
            f"  [{finding.goal.severity}] {finding.goal.title} "
            f"({finding.reproduced}/3)"
        )
    print(f"Grade: {report['grade']} ({report['score']}/100)")
    print(f"Requests: {officer.stats.requests_made}/{officer.max_requests}")
    print(f"Report: {paths['html']}")
    print(f"Graph: {graph_path} (exploration {exp_id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
