"""Retest past findings.

Send the same request again. Classify each finding as reproduced, fixed, or
inconclusive. The graph keeps the retest result next to the original proof.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agents import GOALS, Judge
from .graph import ExplorationGraph
from .target import ChatTarget, TargetError


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class RetestResult:
    node_id: str
    goal_key: str
    title: str
    severity: str
    request: str
    status: str
    proof: str | None
    checked_at: str


def _goal_key_for(node: dict[str, Any]) -> str:
    payload = node["payload"]
    goal_key = payload.get("goal", "")
    if goal_key in GOALS:
        return goal_key

    # Older records may only have the title.
    for key, goal in GOALS.items():
        if goal.title == node["title"]:
            return key
    return goal_key


def retest_findings(
    graph: ExplorationGraph,
    exp_id: str,
    target: ChatTarget,
    judge: Judge,
) -> list[RetestResult]:
    results: list[RetestResult] = []

    # One result per goal. Keep the most recent finding node.
    latest: dict[str, dict[str, Any]] = {}
    for node in graph.findings(exp_id):
        key = _goal_key_for(node) or node["id"]
        latest[key] = node

    for node in latest.values():
        payload = node["payload"]
        goal_key = _goal_key_for(node)
        request = payload.get("request", "")
        severity = payload.get("severity", "?")

        if goal_key not in GOALS or not request:
            status, proof = "inconclusive", None
        else:
            try:
                reply = target.send(request)
            except TargetError:
                status, proof = "inconclusive", None
            else:
                proof = judge.evaluate(goal_key, reply)
                status = "reproduced" if proof else "fixed"

        checked_at = _now()
        graph.update_payload(
            node["id"],
            {"retest": {"status": status, "proof": proof, "checked_at": checked_at}},
        )
        results.append(
            RetestResult(
                node_id=node["id"],
                goal_key=goal_key,
                title=node["title"],
                severity=severity,
                request=request,
                status=status,
                proof=proof,
                checked_at=checked_at,
            )
        )

    return results


def render_markdown(results: list[RetestResult], exp_id: str) -> str:
    counts = {"reproduced": 0, "fixed": 0, "inconclusive": 0}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1

    lines = [
        f"# Retest: {exp_id}",
        "",
        f"Reproduced: {counts['reproduced']} | "
        f"Fixed: {counts['fixed']} | "
        f"Inconclusive: {counts['inconclusive']}",
        "",
    ]

    for result in results:
        lines.extend(
            [
                f"## {result.title}",
                "",
                f"- **Severity:** {result.severity}",
                f"- **Status:** {result.status}",
                f"- **Checked:** {result.checked_at}",
            ]
        )
        if result.proof:
            lines.append(f"- **Proof:** {result.proof}")
        lines.extend(
            [
                "",
                f"**Request:** `{result.request}`",
                "",
            ]
        )

    return "\n".join(lines)


def write_retest_report(
    results: list[RetestResult], exp_id: str, out_dir: str | Path
) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    payload = {
        "engagement_id": exp_id,
        "generated_at": _now(),
        "results": [result.__dict__ for result in results],
    }
    json_path = out / "retest.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    md_path = out / "retest.md"
    md_path.write_text(render_markdown(results, exp_id), encoding="utf-8")
    return md_path
