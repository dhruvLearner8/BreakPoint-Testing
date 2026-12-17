"""The engine: planner rounds and worker runs over one exploration graph.

Loop:
1. The planner reads the graph and dispatches 0..4 intents (or proves goals).
2. Workers claim open intents and run them, up to ``max_workers`` at once.
   Each worker writes facts, findings, and assets back to the graph.
3. The graph changed, so the planner wakes for the next round.
4. Stop when every goal is proven, the planner finishes, or a budget ends.

The graph (SQLite) is the shared memory. Every worker has its own
connection, workspace, and cookie jar. Every target request still goes
through the shared SafetyOfficer.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from ..graph import ExplorationGraph
from ..llm import LLMClient
from ..safety import SafetyStop
from ..url_tools import MCP_REA_WEB_TOOLS, UrlTools
from ..workspace import Workspace
from . import Usage
from .planner import Planner
from .worker import Worker

DEFAULT_MAX_ROUNDS = 10
DEFAULT_MAX_WORKERS = 2
DEFAULT_WORKER_TURNS = 16
DEFAULT_WORKER_SECONDS = 300.0
DEFAULT_MAX_TOKENS = 2_500_000
DEFAULT_MAX_SECONDS = 3600.0


def _open_graph(path: Path) -> ExplorationGraph:
    graph = ExplorationGraph(path)
    try:
        graph.conn.execute("PRAGMA journal_mode = WAL")
        graph.conn.execute("PRAGMA busy_timeout = 5000")
    except Exception:  # noqa: BLE001 - pragmas are best effort
        pass
    return graph


class Engine:
    def __init__(
        self,
        officer: Any,
        llm: LLMClient,
        run_dir: str | Path,
        target_url: str,
        goal: str,
        exp_id: str,
        authenticator: Any | None = None,
        max_rounds: int = DEFAULT_MAX_ROUNDS,
        max_workers: int = DEFAULT_MAX_WORKERS,
        worker_turns: int = DEFAULT_WORKER_TURNS,
        worker_seconds: float = DEFAULT_WORKER_SECONDS,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        max_seconds: float = DEFAULT_MAX_SECONDS,
        resume: bool = False,
        mcp_clients: list[tuple[str, Any]] | None = None,
        sandbox: str = "auto",
        sandbox_image: str | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> None:
        self.officer = officer
        self.llm = llm
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.run_dir / "graph.db"
        self.target_url = target_url
        self.goal = goal
        self.exp_id = exp_id
        self.authenticator = authenticator
        self.max_rounds = max_rounds
        self.max_workers = max(1, max_workers)
        self.worker_turns = worker_turns
        self.worker_seconds = worker_seconds
        self.max_tokens = max_tokens
        self.max_seconds = max_seconds
        self.resume = resume
        self.mcp_clients = list(mcp_clients or [])
        self.sandbox = sandbox
        self.sandbox_image = sandbox_image
        self.progress = progress or (lambda _m: None)

        self.usage = Usage()
        self.goal_id = ""
        self.app_asset_id: str | None = None
        self.rounds_done = 0
        self.stop_reason = ""
        self.elapsed_before = 0.0
        self._started = time.monotonic()
        self._print_lock = threading.Lock()

    # -- state ------------------------------------------------------------

    def _say(self, message: str) -> None:
        with self._print_lock:
            self.progress(message)

    def elapsed(self) -> float:
        return self.elapsed_before + (time.monotonic() - self._started)

    def _state_path(self) -> Path:
        return self.run_dir / "state.json"

    def _save_state(self) -> None:
        state = {
            "exp_id": self.exp_id,
            "goal_id": self.goal_id,
            "app_asset_id": self.app_asset_id,
            "target_url": self.target_url,
            "goal": self.goal,
            "rounds_done": self.rounds_done,
            "elapsed_seconds": round(self.elapsed(), 1),
            "tokens": self.usage.snapshot(),
            "stop_reason": self.stop_reason,
        }
        self._state_path().write_text(
            json.dumps(state, indent=2), encoding="utf-8"
        )

    def _load_state(self) -> bool:
        path = self._state_path()
        if not self.resume or not path.is_file():
            return False
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if state.get("exp_id") != self.exp_id:
            return False
        self.goal_id = str(state.get("goal_id") or "")
        self.app_asset_id = state.get("app_asset_id")
        self.rounds_done = int(state.get("rounds_done", 0))
        self.elapsed_before = float(state.get("elapsed_seconds", 0.0))
        self._started = time.monotonic()
        tokens = state.get("tokens") or {}
        self.usage.input_tokens = int(tokens.get("input", 0))
        self.usage.output_tokens = int(tokens.get("output", 0))
        return True

    # -- seed -------------------------------------------------------------

    def seed(self, graph: ExplorationGraph) -> None:
        graph.create_exploration(
            self.exp_id,
            self.target_url,
            meta={"mode": "engine", "goal": self.goal},
        )
        self.goal_id = graph.add_node(
            self.exp_id,
            "goal",
            self.goal,
            {"goal": self.goal, "source": "engine"},
            status="open",
        )
        parsed = urlparse(self.target_url)
        host = parsed.hostname or "target"
        origin = f"{parsed.scheme}://{parsed.netloc}"
        domain = graph.add_asset(self.exp_id, "domain", host)
        service = graph.add_asset(
            self.exp_id, "service", origin, parent_id=domain
        )
        self.app_asset_id = graph.add_asset(
            self.exp_id, "app", "web app", parent_id=service
        )
        graph.add_asset(
            self.exp_id,
            "endpoint",
            self.target_url,
            parent_id=self.app_asset_id,
        )

    # -- budget checks ----------------------------------------------------

    def _stop_check(self) -> str:
        try:
            self.officer.check_kill_switch()
        except SafetyStop as exc:
            return str(exc)
        if self.elapsed() >= self.max_seconds:
            return "time limit reached"
        if self.usage.total >= self.max_tokens:
            return "token budget exhausted"
        return ""

    def _requests_left(self) -> int | None:
        remaining = getattr(self.officer, "remaining_requests", None)
        return remaining if isinstance(remaining, int) else None

    def _all_goals_done(self, graph: ExplorationGraph) -> bool:
        goals = graph.nodes(self.exp_id, kind="goal")
        return bool(goals) and all(g["status"] == "done" for g in goals)

    # -- worker thread ----------------------------------------------------

    def _run_worker(
        self,
        intent_id: str,
        goal_id: str,
        app_asset_id: str | None,
        request_budget: int | None = None,
    ) -> dict[str, Any]:
        graph = _open_graph(self.db_path)
        workspace = Workspace(self.run_dir / "workers" / intent_id)
        actor = f"worker-{intent_id[-6:]}"
        tools = UrlTools(
            self.officer,
            workspace,
            target_url=self.target_url,
            authenticator=self.authenticator,
            traffic_path=self.run_dir / "traffic.db",
            exp_id=self.exp_id,
            actor=actor,
            sandbox=self.sandbox,
            sandbox_image=self.sandbox_image,
        )
        for name, client in self.mcp_clients:
            tools.add_mcp(
                name, client, only=MCP_REA_WEB_TOOLS if name == "rea" else None
            )
        try:
            worker = Worker(
                graph=graph,
                exp_id=self.exp_id,
                intent_id=intent_id,
                llm=self.llm,
                tools=tools,
                workspace=workspace,
                goal=self.goal,
                usage=self.usage,
                target_url=self.target_url,
                app_asset_id=app_asset_id,
                max_turns=self.worker_turns,
                max_seconds=self.worker_seconds,
                request_budget=request_budget,
                progress=self._say,
            )
            return worker.run()
        except Exception as exc:  # noqa: BLE001 - one worker must not stop the run
            return {
                "ok": False,
                "intent_id": intent_id,
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            tools.close()
            graph.close()

    # -- loop -------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        graph = _open_graph(self.db_path)
        try:
            if not (self._load_state() and graph.explorations()):
                self.seed(graph)
                self.rounds_done = 0
                self._save_state()

            while self.rounds_done < self.max_rounds:
                reason = self._stop_check()
                if reason:
                    self.stop_reason = reason
                    break
                if self._all_goals_done(graph):
                    self.stop_reason = "goal proven"
                    break

                round_no = self.rounds_done + 1
                budgets = {
                    "round": round_no,
                    "max_rounds": self.max_rounds,
                    "requests": getattr(self.officer, "remaining_requests", "?"),
                    "tokens": max(0, self.max_tokens - self.usage.total),
                    "seconds": max(0, int(self.max_seconds - self.elapsed())),
                }
                planner = Planner(
                    graph=graph,
                    exp_id=self.exp_id,
                    llm=self.llm,
                    goal_id=self.goal_id,
                    goal=self.goal,
                    usage=self.usage,
                    target_url=self.target_url,
                    progress=self._say,
                )
                plan = planner.round(budgets)
                self._say(
                    f"[round {round_no}] planner: +{len(plan['added'])} intents, "
                    f"{len(plan['proven'])} goals proven"
                )

                if plan["finished"]:
                    self.stop_reason = plan["finish_reason"] or "planner finished"
                    break

                if self._all_goals_done(graph):
                    self.stop_reason = "goal proven"
                    break

                open_intents = [
                    node
                    for node in graph.nodes(self.exp_id, kind="intent")
                    if node["status"] in ("open", "queued")
                ]
                left = self._requests_left()
                if open_intents and left is not None and left <= 0:
                    self.stop_reason = "request budget exhausted"
                    break
                if open_intents:
                    results = self._run_workers(open_intents)
                    self._say(
                        f"[round {round_no}] workers: "
                        + ", ".join(
                            f"{r.get('intent_id')}={r.get('status', 'error')}"
                            for r in results
                        )
                    )
                    # A worker may have been cut off; requeue nothing here.
                    graph.expire_leases(self.exp_id)

                self.rounds_done = round_no
                self._save_state()

                if self._all_goals_done(graph):
                    self.stop_reason = "goal proven"
                    break
                if not open_intents and not plan["added"]:
                    self.stop_reason = "no more directions"
                    break
                if self._stop_check():
                    self.stop_reason = self._stop_check()
                    break
            else:
                self.stop_reason = "round budget exhausted"

            if not self.stop_reason:
                self.stop_reason = "stopped"
            self._save_state()
            return self.summary(graph)
        finally:
            graph.close()

    def _run_workers(self, intents: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        remaining = getattr(self.officer, "remaining_requests", None)
        share: int | None = None
        if isinstance(remaining, int):
            share = max(6, remaining // max(1, len(intents)))
            share = min(share, 20)
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {
                pool.submit(
                    self._run_worker,
                    node["id"],
                    self.goal_id,
                    self.app_asset_id,
                    share,
                ): node["id"]
                for node in intents
            }
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        {
                            "ok": False,
                            "intent_id": futures[future],
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
        return results

    # -- summary ----------------------------------------------------------

    def summary(self, graph: ExplorationGraph | None = None) -> dict[str, Any]:
        close = False
        if graph is None:
            graph = _open_graph(self.db_path)
            close = True
        try:
            findings = graph.findings(self.exp_id)
            goals = graph.nodes(self.exp_id, kind="goal")
            assets = graph.assets(self.exp_id)
            coverage = graph.coverage(self.exp_id)
            tested = sum(1 for row in coverage if row.get("tested"))
            stats = None
            if hasattr(self.officer, "summary"):
                try:
                    stats = self.officer.summary()
                except Exception:  # noqa: BLE001
                    stats = None
            traffic_count = 0
            try:
                from ..traffic import TrafficStore

                store = TrafficStore(self.run_dir / "traffic.db")
                try:
                    traffic_count = store.count(self.exp_id)
                finally:
                    store.close()
            except Exception:  # noqa: BLE001
                traffic_count = 0
            return {
                "exp_id": self.exp_id,
                "target": self.target_url,
                "goal": self.goal,
                "rounds": self.rounds_done,
                "stop_reason": self.stop_reason,
                "tokens": self.usage.snapshot(),
                "elapsed_seconds": round(self.elapsed(), 1),
                "safety": stats,
                "goals": [
                    {
                        "id": g["id"],
                        "title": g["title"],
                        "status": g["status"],
                        "proof": g["payload"].get("proof"),
                    }
                    for g in goals
                ],
                "findings": [
                    {
                        "id": f["id"],
                        "title": f["title"],
                        "severity": f["payload"].get("severity"),
                        "proven": f["payload"].get("proven", False),
                        "traffic_refs": f["payload"].get("traffic_refs", []),
                        "evidence": f["payload"].get("evidence", ""),
                    }
                    for f in findings
                ],
                "coverage": {"tested": tested, "total": len(assets)},
                "traffic_exchanges": traffic_count,
                "workspace": str(self.run_dir),
            }
        finally:
            if close:
                graph.close()
