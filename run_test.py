#!/usr/bin/env python3
"""Breakpoint entry point.

Phase 0: load the scope, prove ownership, and report the budget.
Phase 1 will run the Scout and the attackers here.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from swarm.safety import SafetyOfficer, SafetyStop, load_scope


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

    endpoint = scope["target"]["endpoint"]
    print(f"Ownership verified: {endpoint}")
    print(
        f"Budget: {officer.remaining_requests} requests "
        f"at {officer.rate_per_second:g}/s"
    )

    if args.check_only:
        return 0

    Path(args.out).mkdir(parents=True, exist_ok=True)
    print("Engine not wired yet (Phase 1). Safety check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
