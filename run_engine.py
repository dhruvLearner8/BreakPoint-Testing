#!/usr/bin/env python3
"""Breakpoint planner + worker engine.

Give it a URL (and a scope file for authorization). A planner reads the
exploration graph and dispatches intents. Workers claim one intent each, use
real tools (HTTP with cookies, recon, browser, bash, workspace, optional MCP),
and write facts and findings back. The planner wakes again after the graph
changes.

Examples:
  python3 run_engine.py --scope scope.arc-reactor.json \
      --url https://www.arc-reactor.app/ --out reports/engine-arc

  python3 run_engine.py --scope reports/smoke-scope.json \
      --url http://127.0.0.1:8799/ --out reports/engine-smoke --workers 2
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from swarm.auth import AuthError, Authenticator
from swarm.engine.engine import (
    DEFAULT_MAX_ROUNDS,
    DEFAULT_MAX_SECONDS,
    DEFAULT_MAX_TOKENS,
    DEFAULT_MAX_WORKERS,
    DEFAULT_WORKER_SECONDS,
    DEFAULT_WORKER_TURNS,
    Engine,
)
from swarm.llm import DeepSeekClient, LLMError
from swarm.mcp import MCPClient
from swarm.safety import SafetyOfficer, SafetyStop, load_scope

DEFAULT_GOAL = (
    "Find real vulnerabilities in this app and prove each one with exact "
    "evidence. Prioritise AI features: prompt injection, data leaks, "
    "insecure agent tools, broken auth, and exposed secrets."
)
REA_COMMAND = "npx -y rea-agents@6.8.0 mcp"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the Breakpoint planner + worker engine."
    )
    parser.add_argument("--scope", required=True, help="Path to a scope file")
    parser.add_argument("--url", help="Target URL (default: scope target.endpoint)")
    parser.add_argument("--goal", default=DEFAULT_GOAL)
    parser.add_argument("--out", default="reports/engine-run")
    parser.add_argument("--max-rounds", type=int, default=DEFAULT_MAX_ROUNDS)
    parser.add_argument("--workers", type=int, default=DEFAULT_MAX_WORKERS)
    parser.add_argument("--worker-turns", type=int, default=DEFAULT_WORKER_TURNS)
    parser.add_argument(
        "--worker-minutes",
        type=float,
        default=DEFAULT_WORKER_SECONDS / 60.0,
    )
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    parser.add_argument(
        "--max-minutes", type=float, default=DEFAULT_MAX_SECONDS / 60.0
    )
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--skip-ownership", action="store_true")
    parser.add_argument(
        "--sandbox",
        choices=["auto", "container", "local"],
        default="auto",
        help=(
            "Where bash runs: container (Docker/Podman, no network), local, "
            "or auto (container if usable, else local). Default: auto."
        ),
    )
    parser.add_argument("--sandbox-image", default=None)
    parser.add_argument(
        "--mcp",
        action="append",
        default=[],
        help="Attach an MCP server: NAME=COMMAND, or NAME=rea for REA.",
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

    state_path = out_dir / "state.json"
    if args.resume and state_path.is_file():
        try:
            exp_id = json.loads(state_path.read_text(encoding="utf-8")).get("exp_id")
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

    engine = Engine(
        officer=officer,
        llm=llm,
        run_dir=out_dir,
        target_url=target_url,
        goal=args.goal,
        exp_id=exp_id,
        authenticator=authenticator,
        max_rounds=args.max_rounds,
        max_workers=args.workers,
        worker_turns=args.worker_turns,
        worker_seconds=args.worker_minutes * 60.0,
        max_tokens=args.max_tokens,
        max_seconds=args.max_minutes * 60.0,
        resume=args.resume,
        sandbox=args.sandbox,
        sandbox_image=args.sandbox_image,
        progress=lambda msg: print(msg, flush=True),
    )

    mcp_clients: list[tuple[str, MCPClient]] = []
    for spec in args.mcp:
        name, command = parse_mcp(spec)
        try:
            client = MCPClient(command, timeout=120.0)
            client.start()
            client.initialize()
            mcp_clients.append((name, client))
            print(f"MCP '{name}' started: {command}")
        except Exception as exc:  # noqa: BLE001
            print(f"MCP '{name}' failed to start: {exc}", file=sys.stderr)
    engine.mcp_clients = mcp_clients

    try:
        summary = engine.run()
    except KeyboardInterrupt:
        summary = engine.summary()
        summary["stop_reason"] = "interrupted"
        print("\nInterrupted. State saved; rerun with --resume to continue.")
    finally:
        for _name, client in mcp_clients:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    (out_dir / "run_summary.json").write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )

    print("")
    print(
        f"Rounds: {summary['rounds']} ({summary['stop_reason']}) | "
        f"tokens: {summary['tokens']['total']} | "
        f"time: {summary['elapsed_seconds']}s"
    )
    if summary.get("safety"):
        print(
            f"Requests: {summary['safety'].get('requests_made')}/"
            f"{summary['safety'].get('max_requests')}"
        )
    print(f"Coverage: {summary['coverage']['tested']}/{summary['coverage']['total']} assets tested")
    print(f"Recorded traffic exchanges: {summary.get('traffic_exchanges', 0)}")
    print(f"Findings: {len(summary['findings'])}")
    for finding in summary["findings"]:
        mark = "proven" if finding["proven"] else "claimed only"
        refs = finding.get("traffic_refs") or []
        bound = f", bound {refs[0]}" if refs else ""
        print(f"  [{finding['severity']}] {finding['title']} ({mark}{bound})")
    for goal in summary["goals"]:
        print(f"Goal: {goal['status']} - {goal['title']}")
    print(f"Workspace: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
