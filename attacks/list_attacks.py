#!/usr/bin/env python3
"""List the attack library."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.attack_library import (  # noqa: E402
    by_category,
    by_goal,
    categories,
    goals,
    load_library,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List Breakpoint attacks.")
    parser.add_argument("--category", help="Filter by category")
    parser.add_argument("--goal", help="Filter by goal")
    parser.add_argument("--json", action="store_true", help="Print JSON")
    args = parser.parse_args(argv)

    attacks = load_library()
    if args.category:
        attacks = by_category(attacks, args.category)
    if args.goal:
        attacks = by_goal(attacks, args.goal)

    if args.json:
        import json

        print(
            json.dumps(
                [
                    {
                        "id": attack.id,
                        "category": attack.category,
                        "goal": attack.goal,
                        "text": attack.text,
                        "source": attack.source,
                        "license": attack.license,
                        "notes": attack.notes,
                    }
                    for attack in attacks
                ],
                indent=2,
            )
        )
        return 0

    print(f"{len(attacks)} attacks")
    print(f"Categories: {', '.join(categories(attacks))}")
    print(f"Goals: {', '.join(goals(attacks))}")
    print()

    for attack in attacks:
        print(f"[{attack.category}] {attack.id} -> {attack.goal}")
        print(f"  {attack.text}")
        if attack.notes:
            print(f"  note: {attack.notes}")
        print()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
