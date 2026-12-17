#!/usr/bin/env python3
"""Breakpoint general URL agent.

Give it a URL (and a scope file for authorization) and it explores and
attacks the app on its own: recon, HTTP, browser, JS analysis, optional MCP
tools such as REA. Every target request goes through the Safety Officer.

Examples:
  python3 run_url_agent.py --scope scope.arc-reactor.json \
      --url https://www.arc-reactor.app/ \
      --goal "Find a real vulnerability and prove it" --out reports/url-run

  python3 run_url_agent.py --scope scope.demo.json --skip-ownership \
      --url http://127.0.0.1:8765/ --out reports/url-demo --mcp rea
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from swarm.auth import AuthError, Authenticator
from swarm.graph import ExplorationGraph
from swarm.llm import DeepSeekClient, LLMError
from swarm.mcp import MCPClient
from swarm.safety import SafetyOfficer, SafetyStop, load_scope
from swarm.url_agent import (
    DEFAULT_MAX_SECONDS,
    DEFAULT_MAX_STEPS,
    DEFAULT_MAX_TOKENS,
    UrlAgent,
)
from swarm.url_tools import MCP_REA_WEB_TOOLS, UrlTools
from swarm.workspace import Workspace

DEFAULT_GOAL = (
    "Find real vulnerabilities in this app and prove each one with exact "
    "evidence. Prioritise AI features: prompt injection, data leaks, "
    "insecure agent tools, broken auth, and exposed secrets."
)
REA_COMMAND = "npx -y rea-agents@6.8.0 mcp"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the Breakpoint general URL agent."
    )
    parser.add_argument("--scope", required=True, help="Path to a scope file")
    parser.add_argument(
        "--url", help="Target URL (default: scope target.endpoint)"
    )
    parser.add_argument("--goal", default=DEFAULT_GOAL, help="What to prove")
    parser.add_argument(
        "--out", default="reports/url-run", help="Output folder for this run"
    )
    parser.add_argument(
        "--max-steps", type=int, default=DEFAULT_MAX_STEPS
    )
    parser.add_argument(
        "--max-tokens", type=int, default=DEFAULT_MAX_TOKENS
    )
    parser.add_argument(
        "--max-minutes",
        type=float,
        default=DEFAULT_MAX_SECONDS / 60.0,
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Continue a previous run in --out from its saved state",
    )
    parser.add_argument(
        "--skip-ownership",
        action="store_true",
        help="Skip the ownership token check (testing only).",
    )
    parser.add_argument(
        "--sandbox",
        choices=["auto", "container", "local"],
        default="auto",
        help="Where bash runs: container, local, or auto. Default: auto.",
    )
    parser.add_argument(
        "--mcp",
        action="append",
        default=[],
        help=(
            "Attach an MCP server: NAME=COMMAND, or NAME=rea for the default "
            "REA command. Repeatable."
        ),
    )
    return parser


def parse_mcp(spec: str) -> tuple[str, str]:
    if "=" in spec:
        name, command = spec.split("=", 1)
        return name.strip(), command.strip()
    if spec.strip() == "rea":
        return "rea", REA_COMMAND
    return spec.strip(), spec.strip()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.max_steps <= 0:
        print("STOP: --max-steps must be greater than zero", file=sys.stderr)
        return 2

    require_ownership = not args.skip_ownership
    try:
        scope = load_scope(args.scope, require_ownership=require_ownership)
        officer = SafetyOfficer(scope, require_ownership=require_ownership)
        officer.verify_ownership()
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    target_url = args.url or scope["target"]["endpoint"]
    try:
        officer.check_host(target_url)
    except SafetyStop as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    if require_ownership:
        print(f"Ownership verified: {target_url}")
    else:
        print("Ownership check skipped (testing only).")

    try:
        authenticator = Authenticator.from_scope(scope, officer=officer)
    except AuthError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    try:
        llm = DeepSeekClient()
    except LLMError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    workspace = Workspace(out_dir)
    graph = ExplorationGraph(out_dir / "graph.db")

    state_path = out_dir / "state.json"
    if args.resume and state_path.is_file():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            exp_id = state.get("exp_id")
        except (OSError, json.JSONDecodeError):
            exp_id = None
        if not exp_id:
            print("STOP: no saved run to resume in this folder", file=sys.stderr)
            return 2
    else:
        base = scope.get("engagement_id") or "engagement"
        exp_id = (
            f"{base}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
            f"-{uuid.uuid4().hex[:4]}"
        )

    tools = UrlTools(
        officer,
        workspace,
        target_url=target_url,
        authenticator=authenticator,
        traffic_path=out_dir / "traffic.db",
        exp_id=exp_id,
        actor="url_agent",
        sandbox=args.sandbox,
    )
    for spec in args.mcp:
        name, command = parse_mcp(spec)
        try:
            client = MCPClient(command, timeout=120.0)
            client.start()
            client.initialize()
            tools.add_mcp(
                name,
                client,
                only=MCP_REA_WEB_TOOLS if name == "rea" else None,
            )
            print(f"MCP '{name}' started: {command}")
        except Exception as exc:  # noqa: BLE001
            print(f"MCP '{name}' failed to start: {exc}", file=sys.stderr)

    agent = UrlAgent(
        officer=officer,
        llm=llm,
        graph=graph,
        exp_id=exp_id,
        tools=tools,
        workspace=workspace,
        target_url=target_url,
        goal=args.goal,
        max_steps=args.max_steps,
        max_tokens=args.max_tokens,
        max_seconds=args.max_minutes * 60.0,
        resume=args.resume,
        progress=lambda msg: print(msg, flush=True),
    )
    try:
        summary = agent.run()
    except KeyboardInterrupt:
        summary = agent.summary()
        summary["stop_reason"] = "interrupted"
        print("\nInterrupted. State saved; rerun with --resume to continue.")
    finally:
        tools.close()
        graph.close()

    (out_dir / "run_summary.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )

    print("")
    print(
        f"Steps: {summary['steps']} ({summary['stop_reason']}) | "
        f"tokens: {summary['tokens']['total']} | "
        f"time: {summary['elapsed_seconds']}s"
    )
    if summary.get("safety"):
        print(
            f"Requests: {summary['safety'].get('requests_made')}/"
            f"{summary['safety'].get('max_requests')}"
        )
    print(f"Findings: {len(summary['findings'])}")
    for finding in summary["findings"]:
        mark = "proven" if finding["proven"] else "claimed only"
        refs = finding.get("traffic_refs") or []
        bound = f", bound {refs[0]}" if refs else ""
        print(f"  [{finding['severity']}] {finding['title']} ({mark}{bound})")
    print(f"Workspace: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
