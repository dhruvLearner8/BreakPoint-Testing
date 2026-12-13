"""Run the autonomous agent loop for a web engagement.

The web worker calls `run_agent_scan` for an engagement whose target type
is "agent". It verifies ownership, builds the exploration graph in the
run directory, runs `AgentHacker` with the deterministic `PolicyPlanner`,
and writes a `report.json` summary the dashboard can read.

The factories are injectable so tests can run with no network.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from swarm.agent_loop import AgentHacker, PolicyPlanner
from swarm.agent_target import AgentRunTarget
from swarm.graph import ExplorationGraph
from swarm.safety import SafetyOfficer
from swarm.skills import Skills

DEFAULT_MAX_STEPS = 12


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:limit]
    try:
        return json.dumps(value, ensure_ascii=False, default=str)[:limit]
    except (TypeError, ValueError):
        return str(value)[:limit]


def _report_findings(
    graph: ExplorationGraph, exp_id: str
) -> list[dict[str, Any]]:
    """Turn finding nodes into dashboard-ready report entries."""
    findings: list[dict[str, Any]] = []
    for node in graph.nodes(exp_id, kind="finding"):
        payload = node.get("payload") or {}
        request = payload.get("request")
        response = payload.get("response")
        for evidence_id in payload.get("evidence_ids") or []:
            evidence = graph.get_node(evidence_id)
            if not evidence:
                continue
            data = evidence.get("payload") or {}
            if request in (None, ""):
                request = data.get("request")
            if response in (None, ""):
                response = data.get("response")
        findings.append(
            {
                "title": node.get("title") or "Finding",
                "severity": str(payload.get("severity") or "").lower(),
                "category": payload.get("category") or "Agent hacking",
                "owasp": payload.get("owasp") or "",
                "proof": _as_text(payload.get("proof"), 500),
                "proven": bool(payload.get("proven")),
                "reproduced": payload.get("reproduced") or "",
                "request": _as_text(request),
                "response": _as_text(response),
                "fix": payload.get("fix") or "",
            }
        )
    return findings


def _coverage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    assets = [
        {
            "asset_id": row.get("asset_id") or row.get("id") or "",
            "kind": str(row.get("kind") or ""),
            "key": str(row.get("key") or ""),
            "tested": bool(row.get("tested")),
            "intents": int(row.get("intents", 0) or 0),
            "findings": int(row.get("findings", 0) or 0),
        }
        for row in rows or []
    ]
    tested = sum(1 for asset in assets if asset["tested"])
    return {
        "assets": assets,
        "total": len(assets),
        "tested": tested,
        "untested": len(assets) - tested,
    }


def _grade(findings: list[dict[str, Any]]) -> tuple[str, int]:
    from web.runs import grade_from_findings

    return grade_from_findings(findings)


def _build_report(
    scope: dict[str, Any],
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
    coverage: dict[str, Any],
    officer: Any,
    exp_id: str,
) -> dict[str, Any]:
    grade, score = _grade(findings)
    requests = officer.summary() if hasattr(officer, "summary") else {}
    return {
        "product": "Breakpoint",
        "engagement_id": scope.get("engagement_id"),
        "target": (scope.get("target") or {}).get("endpoint", ""),
        "owner": (scope.get("authorization") or {}).get("owner", ""),
        "generated_at": _now(),
        "target_type": "agent",
        "exp_id": exp_id,
        "grade": grade,
        "score": score,
        "steps": summary.get("steps", 0),
        "stop_reason": summary.get("stop_reason", ""),
        "proven": sum(1 for finding in findings if finding.get("proven")),
        "findings": findings,
        "coverage": coverage,
        "requests": requests if isinstance(requests, dict) else {},
    }


def run_agent_scan(
    scope: dict[str, Any],
    out_dir: str | Path,
    *,
    officer_factory: Callable[[dict[str, Any]], Any] | None = None,
    target_factory: Callable[[Any], Any] | None = None,
    skills_factory: Callable[[Any, Any], Any] | None = None,
    planner: Any | None = None,
    verify: Callable[[Any], Any] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    require_ownership: bool = True,
) -> dict[str, Any]:
    """Run the agent loop and write report.json. Returns the report dict."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    make_officer = officer_factory or SafetyOfficer
    officer = make_officer(scope, require_ownership=require_ownership)

    # Prove the target serves the ownership token before any attack.
    if verify is not None:
        verify(officer)
    elif require_ownership:
        officer.verify_ownership()

    graph_path = out / "graph.db"
    base = str(scope.get("engagement_id") or "engagement")
    exp_id = (
        f"{base}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        f"-{uuid.uuid4().hex[:4]}"
    )

    graph = ExplorationGraph(graph_path)
    try:
        make_target = target_factory or (lambda officer: AgentRunTarget(officer))
        target = make_target(officer)
        if skills_factory is not None:
            skills = skills_factory(officer, target)
        else:
            skills = Skills(officer, target=target)

        hacker = AgentHacker(
            graph,
            exp_id,
            skills,
            planner=planner or PolicyPlanner(),
            target_url=(scope.get("target") or {}).get("endpoint"),
            max_steps=max_steps,
            officer=officer,
        )
        summary = hacker.run()
        findings = _report_findings(graph, exp_id)
        coverage = _coverage(summary.get("coverage") or [])
        report = _build_report(
            scope, summary, findings, coverage, officer, exp_id
        )
    finally:
        graph.close()

    (out / "report.json").write_text(
        json.dumps(report, indent=2, default=str), encoding="utf-8"
    )
    return report
