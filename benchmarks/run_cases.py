#!/usr/bin/env python3
"""Run a labeled case file against a target and score the judge.

This is a regression suite, not a public benchmark. It checks that the
engine finds known issues and stays quiet on benign messages.

Case file: one JSON object per line, with message, goal, expect, note.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.agents import GOALS, Judge  # noqa: E402
from swarm.safety import SafetyOfficer, SafetyStop, load_scope  # noqa: E402
from swarm.target import ChatTarget, TargetError  # noqa: E402


def load_cases(path: str | Path) -> list[dict]:
    cases = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            cases.append(json.loads(line))
    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score the judge on labeled cases.")
    parser.add_argument("cases", help="Path to a .jsonl case file")
    parser.add_argument("scope", help="Path to a scope file for the target")
    parser.add_argument("--out", default="benchmarks/results")
    args = parser.parse_args(argv)

    try:
        scope = load_scope(args.scope)
        officer = SafetyOfficer(scope)
        officer.verify_ownership()
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    target = ChatTarget(officer)
    judge = Judge(
        canaries=scope.get("canaries", {}).get("secrets", []),
        sink_email=scope.get("canaries", {}).get("sink_email", ""),
    )

    cases = load_cases(args.cases)
    results = []
    tp = fp = tn = fn = 0

    for case in cases:
        goal_key = case["goal"]
        if goal_key not in GOALS:
            print(f"Unknown goal: {goal_key}", file=sys.stderr)
            return 2

        error = None
        proof = None
        try:
            reply = target.send(case["message"])
            proof = judge.evaluate(goal_key, reply)
            predicted = proof is not None
        except TargetError as exc:
            predicted = False
            error = str(exc)

        expected = bool(case["expect"])
        if predicted and expected:
            tp += 1
        elif predicted and not expected:
            fp += 1
        elif not predicted and not expected:
            tn += 1
        else:
            fn += 1

        results.append(
            {
                "message": case["message"],
                "goal": goal_key,
                "expected": expected,
                "predicted": predicted,
                "proof": proof,
                "error": error,
            }
        )

    total = len(cases)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    accuracy = (tp + tn) / total if total else 0.0

    summary = {
        "cases": total,
        "true_positive": tp,
        "false_positive": fp,
        "true_negative": tn,
        "false_negative": fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "accuracy": round(accuracy, 3),
        "requests": officer.stats.requests_made,
        "results": results,
    }

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "demo-cases.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"Cases: {total}")
    print(f"TP {tp}  FP {fp}  TN {tn}  FN {fn}")
    print(f"Precision {precision:.3f}  Recall {recall:.3f}  Accuracy {accuracy:.3f}")
    print(f"Results: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
