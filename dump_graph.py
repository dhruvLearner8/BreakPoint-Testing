#!/usr/bin/env python3
"""Reprint an engagement from graph.db alone."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from swarm.graph import ExplorationGraph


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dump a Breakpoint graph.")
    parser.add_argument("db", help="Path to graph.db")
    args = parser.parse_args(argv)

    path = Path(args.db)
    if not path.is_file():
        print(f"No graph at {path}", file=sys.stderr)
        return 2

    with ExplorationGraph(path) as graph:
        explorations = graph.explorations()
        if not explorations:
            print("No explorations in this graph.")
            return 0

        for exp in explorations:
            print(f"Exploration {exp['id']}")
            print(f"  target: {exp['target']}")
            print(f"  created: {exp['created_at']}")

            counts: dict[str, int] = {}
            for node in graph.nodes(exp["id"]):
                counts[node["kind"]] = counts.get(node["kind"], 0) + 1
            print(f"  nodes: {counts}")

            findings = graph.findings(exp["id"])
            for finding in findings:
                payload = finding["payload"]
                print(
                    f"  [{payload.get('severity', '?')}] {finding['title']} "
                    f"({payload.get('reproduced', '?')}/3)"
                )

            print(f"  open intents: {len(graph.frontier(exp['id']))}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
