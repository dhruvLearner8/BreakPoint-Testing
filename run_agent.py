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
import html
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from swarm.agent_loop import AgentHacker, LLMPlanner, PolicyPlanner
from swarm.agent_target import AgentRunTarget
from swarm.auth import AuthError, Authenticator
from swarm.graph import ExplorationGraph
from swarm.llm import DeepSeekClient, LLMError
from swarm.pdf import html_to_pdf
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
    parser.add_argument(
        "--pdf",
        action="store_true",
        help="Also export a PDF summary of the run",
    )
    parser.add_argument(
        "--skip-ownership",
        action="store_true",
        help=(
            "Skip the ownership token check (testing only). "
            "Only test targets you have permission to test."
        ),
    )
    return parser


def build_planner(name: str):
    """Return a planner. The policy planner is the default and fallback."""
    policy = PolicyPlanner()
    if name == "deepseek":
        return LLMPlanner(DeepSeekClient(), fallback=policy)
    return policy


def write_agent_report(
    summary: dict, scope: dict, out_dir: str | Path
) -> Path:
    """Write a small HTML summary of the agent run for PDF export."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "agent_report.html"

    rows = []
    for finding in summary.get("findings", []):
        mark = "Proven" if finding.get("proven") else "Claimed only"
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(finding.get('severity') or 'unknown'))}</td>"
            f"<td>{html.escape(str(finding.get('title') or 'finding'))}</td>"
            f"<td>{mark}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="3">No findings recorded.</td></tr>')

    target = html.escape(str(scope.get("target", {}).get("endpoint", "")))
    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Breakpoint agent run</title>
<style>
  body {{ margin: 0; background: #f6f7f9; color: #12141a;
         font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
  main {{ max-width: 820px; margin: 0 auto; padding: 32px 20px 64px; }}
  h1 {{ font-size: 26px; margin: 0 0 4px; }}
  .meta {{ color: #5b6472; font-size: 14px; margin-bottom: 24px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff;
           border: 1px solid #e3e6ec; border-radius: 12px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid #e3e6ec; }}
  th {{ background: #f0f2f5; font-size: 13px; text-transform: uppercase;
        letter-spacing: .08em; color: #5b6472; }}
  tr:last-child td {{ border-bottom: 0; }}
</style>
</head>
<body>
<main>
  <h1>Breakpoint agent run</h1>
  <p class="meta">Target: {target}</p>
  <p>Steps: {html.escape(str(summary.get('steps', 0)))}.
     Stop reason: {html.escape(str(summary.get('stop_reason', '')))}.
     Findings: {len(summary.get('findings', []))}.</p>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Proof</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</main>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_steps <= 0:
        parser.error("--max-steps must be greater than zero")

    require_ownership = not args.skip_ownership
    try:
        scope = load_scope(args.scope, require_ownership=require_ownership)
        officer = SafetyOfficer(scope, require_ownership=require_ownership)
        officer.verify_ownership()
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    if require_ownership:
        print(f"Ownership verified: {scope['target']['endpoint']}")
    else:
        print(
            "Ownership check skipped (testing only). "
            "Only test targets you have permission to test."
        )

    try:
        authenticator = Authenticator.from_scope(scope, officer=officer)
    except AuthError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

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

    target = AgentRunTarget(officer, authenticator=authenticator)
    skills = Skills(officer, target=target, authenticator=authenticator)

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
    if args.pdf:
        html_path = write_agent_report(summary, scope, out_dir)
        result = html_to_pdf(html_path, out_dir / "agent_report.pdf")
        if result.ok:
            print(f"PDF: {result.path}")
        else:
            print(f"PDF failed: {result.error}", file=sys.stderr)
    print(f"Graph: {graph_path} (exploration {exp_id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
