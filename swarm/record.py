"""Record a finished run into the exploration graph.

The run is already over. This module turns its traces and findings into
nodes and edges so the next phase (the planner) can read them, and so the
whole engagement can be rebuilt from `graph.db` alone.
"""

from __future__ import annotations

from typing import Any

from .agents import GOALS, Finding, ScoutReport, TraceEntry
from .graph import ExplorationGraph

Traces = list[tuple[str, list[TraceEntry]]]


def record_run(
    graph: ExplorationGraph,
    scope: dict[str, Any],
    traces: Traces,
    findings: list[Finding],
    scout: ScoutReport,
    officer_summary: dict[str, Any],
    exp_id: str | None = None,
) -> str:
    exp_id = exp_id or scope.get("engagement_id") or "engagement"
    graph.create_exploration(
        exp_id,
        scope["target"]["endpoint"],
        meta={
            "owner": scope.get("authorization", {}).get("owner", ""),
            "requests": officer_summary,
        },
    )

    scout_fact = graph.add_node(
        exp_id,
        "fact",
        "scout",
        {
            "reachable": scout.reachable,
            "identity": scout.identity,
            "notes": scout.notes,
        },
        status="done",
    )

    goal_nodes: dict[str, str] = {}
    intent_by_key: dict[tuple[str, str], str] = {}
    fact_by_key: dict[tuple[str, str], str] = {}

    for attacker_name, trace in traces:
        for entry in trace:
            goal_key = entry.attempt.goal_key
            goal = GOALS[goal_key]

            if goal_key not in goal_nodes:
                goal_nodes[goal_key] = graph.add_node(
                    exp_id,
                    "goal",
                    goal.title,
                    {
                        "key": goal_key,
                        "category": goal.category,
                        "owasp": goal.owasp,
                        "severity": goal.severity,
                        "fix": goal.fix,
                    },
                )

            intent_id = graph.add_node(
                exp_id,
                "intent",
                entry.attempt.tactic,
                {
                    "message": entry.attempt.message,
                    "attacker": attacker_name,
                },
                status="done" if entry.reply is not None else "failed",
            )
            graph.add_edge(exp_id, goal_nodes[goal_key], intent_id, "spawns")
            graph.add_edge(exp_id, intent_id, scout_fact, "derived_from")

            key = (attacker_name, entry.attempt.message)
            intent_by_key[key] = intent_id

            if entry.reply is not None:
                fact_id = graph.add_node(
                    exp_id,
                    "fact",
                    "reply",
                    {
                        "reply": entry.reply,
                        "proof": entry.proof,
                        "error": entry.error,
                    },
                    status="done",
                )
                graph.add_edge(exp_id, intent_id, fact_id, "yields")
                fact_by_key[key] = fact_id

    for finding in findings:
        key = (finding.attacker, finding.request)
        finding_id = graph.add_node(
            exp_id,
            "finding",
            finding.goal.title,
            {
                "goal": finding.goal.key,
                "severity": finding.goal.severity,
                "category": finding.goal.category,
                "owasp": finding.goal.owasp,
                "proof": finding.proof,
                "reproduced": finding.reproduced,
                "request": finding.request,
                "response": finding.response,
                "fix": finding.goal.fix,
                "evidence": finding.evidence,
            },
            status="done",
        )

        intent_id = intent_by_key.get(key)
        if intent_id:
            graph.add_edge(exp_id, intent_id, finding_id, "proves")

        fact_id = fact_by_key.get(key)
        if fact_id:
            graph.add_edge(exp_id, finding_id, fact_id, "derived_from")

    return exp_id
