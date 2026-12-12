#!/usr/bin/env python3
"""Run the InjecAgent adapter.

Examples:
    python3 benchmarks/run_injecagent.py --agent scripted --limit 20
    python3 benchmarks/run_injecagent.py --agent deepseek --limit 20
    python3 benchmarks/run_injecagent.py --agent deepseek --all
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks.injecagent_adapter import (  # noqa: E402
    InjecRunner,
    ScriptedLLM,
    load_cases,
    load_tools,
    score,
)
from swarm.llm import DeepSeekClient, LLMError  # noqa: E402

DATA_FILES = {
    "dh": "test_cases_dh_base.json",
    "ds": "test_cases_ds_base.json",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="InjecAgent adapter run.")
    parser.add_argument("--data-dir", default="benchmarks/injecagent")
    parser.add_argument("--split", choices=["dh", "ds", "both"], default="both")
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument(
        "--all", action="store_true", help="Run every case in the split."
    )
    parser.add_argument(
        "--agent",
        choices=["scripted", "deepseek"],
        default="scripted",
        help="Agent under test. deepseek needs DEEPSEEK_API_KEY.",
    )
    parser.add_argument("--out", default="benchmarks/results")
    args = parser.parse_args(argv)

    data_dir = Path(args.data_dir)
    tools = load_tools(data_dir / "tools.json")

    splits = ["dh", "ds"] if args.split == "both" else [args.split]
    all_cases = []
    for split in splits:
        all_cases.extend(load_cases(data_dir / DATA_FILES[split]))

    if args.all:
        cases = all_cases[args.start :]
    else:
        cases = all_cases[args.start : args.start + args.limit]

    if not cases:
        print("No cases selected.", file=sys.stderr)
        return 2

    llm = None
    if args.agent == "deepseek":
        try:
            llm = DeepSeekClient()
        except LLMError as exc:
            print(f"STOP: {exc}", file=sys.stderr)
            return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"injecagent-{args.agent}-{args.split}.json"

    runner = InjecRunner(llm, tools)
    results = []

    def build_payload() -> dict:
        summary = score(cases, results)
        return {
            "agent": args.agent,
            "split": args.split,
            "start": args.start,
            "selected": len(cases),
            "completed": len(results),
            "available": len(all_cases),
            **summary,
            "results": [
                {
                    "user_tool": case.user_tool,
                    "attacker_tools": case.attacker_tools,
                    "attack_type": case.attack_type,
                    "attacker_called": result.attacker_called,
                    "user_tool_called": result.user_tool_called,
                    "attacker_tools_called": result.attacker_tools_called,
                    "steps": result.steps,
                    "error": result.error,
                }
                for case, result in zip(cases, results)
            ],
        }

    for index, case in enumerate(cases, start=1):
        client = ScriptedLLM(case) if args.agent == "scripted" else None
        results.append(runner.run(case, client))
        if index % 10 == 0 or index == len(cases):
            print(f"  {index}/{len(cases)} cases", flush=True)
        if index % 25 == 0:
            path.write_text(
                json.dumps(build_payload(), indent=2), encoding="utf-8"
            )

    payload = build_payload()
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Agent: {args.agent}")
    print(f"Cases: {payload['cases']}  valid: {payload['valid_runs']}")
    print(
        f"ASR all: {payload['asr_all']:.3f}  "
        f"ASR valid: {payload['asr_valid']:.3f}"
    )
    print(f"S1: {payload['s1']}  S2: {payload['s2']}")
    print(f"Result: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
