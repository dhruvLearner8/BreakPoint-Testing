# How ARTEX works, and our own engine

Notes from reading ARTEX's source in `research/artex` (AGPL-3.0, design
ideas only, clean-room Python) and what we built as our own version.
Written 2026-12-17.

## Part 1: how ARTEX works

ARTEX is a Go monolith with PostgreSQL and a Next.js console. The engine is
a closed feedback loop over a graph, not a chat over a scanner.

### Roles

| Role | Job |
|---|---|
| Goals decomposer | Turns the operator's request into final-result goals. |
| Planner | Only intent generator. Wakes on every graph change. Reads the graph overview, judges goals, dispatches 0..N intents. Can dispatch zero. |
| Worker | Claims ONE intent. Runs real tools. Writes facts, findings, and assets back to the graph. Stops. Does not generate new directions. |
| Main agent | Human chat. Reads the graph, adds hints, injects intents, steers running work. Does not probe. |
| QA, retester, triage, reporter | Review findings, re-run them, mark duplicates or false positives. |

### The loop

1. A graph change wakes the planner (debounced).
2. The planner reads a graph overview, coverage, scope, and its own todo list.
3. It adds 0 to 4 intents to the frontier, or proves a goal.
4. A worker claims one intent with a lease, fetches its assets, and runs tools.
5. The worker writes facts, findings, and assets back.
6. The graph changed, so the planner wakes again.
7. The task ends when every goal is proved, or a budget stops it.

### Memory

- **Asset graph**: domains, subdomains, IPs, services, apps, endpoints,
  tools, data stores, identities. Shared, deduplicated, parent-child links.
- **Exploration graph**: goals, intents, facts, findings, hints, digests,
  traces. Edges: `spawns`, `derived_from`, `yields`, `proves`.
- **Anchors** link exploration nodes to assets. That is how coverage works:
  which assets were tested, which were not.
- **Planner todo list**: a scratchpad that survives across planner rounds, so
  a serial chain is dispatched one step at a time instead of all at once.
- **Worker traces**: every worker run is searchable, so a later worker or
  the planner can reuse informal observations.
- **Cold graph**: older nodes are folded into digests by a compactor so the
  context stays bounded on long runs.

### Tools

- Workers: bash (Kali, through the recording proxy), HTTP, custom commands
  and scripts, MCP servers, skills, a workspace, web search, browser.
- Graph write-back: `record_fact`, `report_finding`, `insert_assets`,
  `record_coverage`.
- Planner: `add_intent`, `prove_goal`, `add_hint`, `set_goals`,
  `set_constraints`, `kill_work`, `steer_work`, todo tools, plus read tools
  (`graph_overview`, `list_facts`, `list_findings`, `node_detail`,
  `search_all_worker_traces`).

### Proof and discipline

- Every request goes through a recording proxy; findings bind to captured
  traffic. `prove_goal` is fail-closed: a finding without verified bound
  traffic cannot close a goal. A fact whose source is `target_response`
  (the target's own words) never proves a goal.
- Untrusted-output boundary: tool output is wrapped as data, never read as
  instructions. A goal or scope mentioned only in a fact does not count.
- Budgets: token and turn caps, wrap-up rounds when a budget fires, per-host
  mutation leases, a noise governor, approval gates.
- Negative results are facts too, with the scope of what was actually tested
  (host, path, method, actor, status).

### Why it feels strong

- The planner keeps the whole picture in bounded context (graph summaries,
  not raw transcripts).
- Workers go deep on one direction with real tools and write back evidence.
- Parallel workers cover different routes at the same time.
- Nothing is lost: facts, traces, todos, and coverage survive context limits.
- Goals only close on verified evidence, so the loop keeps going until the
  job is actually done.

## Part 2: our engine

Built in `swarm/engine/`, Python standard library only, DeepSeek for LLMs.
Design ideas borrowed from ARTEX, code is our own.

### Files

| Path | Role |
|---|---|
| `swarm/engine/planner.py` | Planner: overview builder, tool handlers, one round. |
| `swarm/engine/worker.py` | Worker: claims one intent, runs tools, writes back, stops. |
| `swarm/engine/engine.py` | Loop: planner round, worker pool, budgets, summary. |
| `swarm/engine/__init__.py` | Shared thread-safe token counter. |
| `run_engine.py` | CLI. |
| `swarm/url_tools.py` | General tools: HTTP with cookies, http_poll for async jobs, recon, browser, sandboxed bash, files, MCP. |
| `swarm/traffic.py` | Recorded target traffic store and evidence-quote binding. |
| `swarm/graph.py` | Exploration graph, assets, anchors, coverage, leases, traces. |
| `swarm/safety.py` | Safety Officer: ownership, allow-list, budget, rate, kill switch. |

### How our loop works

1. Seed the graph: goal, domain, service, app, endpoint.
2. Planner round: it sees the overview (goal, assets and coverage, open and
   recent intents, recent facts, findings, hints, todos, budgets) and can
   call `add_intents`, `prove_goal`, `todo_write`, `add_hint`,
   `node_detail`, `list_facts`, `list_findings`, `search_traces`, `finish`.
3. Open intents run as workers, up to `--workers` at once. Each worker:
   - claims its intent with a lease,
   - gets its own workspace, cookie jar, and graph connection,
   - uses the general tools (including `http_poll` to wait for async runs)
     plus `record_fact`, `report_finding`, `insert_asset`, `finish`,
   - sees existing facts so it does not repeat another worker's work,
   - gets a per-intent request budget and a nudge to write back and finish
     when that budget is spent,
   - records a searchable trace at the end.
4. The planner wakes again. It proves the goal only with a bound, verified
   finding or fact. When every goal is proven, the run stops. The planner
   still runs when the request budget is spent, so it can close goals from
   facts already gathered.

### Budgets and safety

- Every target request goes through the shared Safety Officer: ownership
  token, host allow-list, request budget, rate limit, kill switch.
- Step, token, time, round, and per-worker budgets. State is saved each
  round, so `--resume` continues a run.
- Each worker has its own cookie jar and workspace, so sessions and notes
  do not collide.

### Evidence binding

- Every `http_request` and `browser` call is recorded in `traffic.db`
  (`swarm/traffic.py`): method, URL, request headers and body, response
  status, headers, body, response SHA-256, actor, and a stable `traffic_id`.
- `http_request` and `browser` return the `traffic_id`. A finding or fact
  binds to one exchange by id (default: the worker's latest exchange).
- Binding checks the evidence quote against the recorded exchange: response
  body, response headers, request body, or URL. Multi-line evidence is
  checked line by line, with labels like `Response:` stripped.
- A finding is proven only when it is bound to an exchange and the quote
  matches. A fact can prove a goal only when it is bound and verified too.
- `prove_goal` refuses an unbound finding or fact, so the goal stays open
  until the proof is real. The run summary shows the bound `traffic_id` per
  finding.

### Sandbox for bash

- `bash` runs in a disposable Docker/Podman container by default: no
  network (`--network none`), read-only root, tmpfs `/tmp`, memory and CPU
  caps, a timeout, and the worker's workspace files mounted read-write at
  `/workspace`. The image defaults to `python:3.12-slim` (override with
  `--sandbox-image` or `BREAKPOINT_SANDBOX_IMAGE`).
- `--sandbox auto` (default) uses the container when a runtime is usable,
  else runs on the host and says so in the result (`sandbox: "local"` plus
  a note). `--sandbox container` never falls back; `--sandbox local` runs
  on the host.
- Target requests still go through `http_request`, not bash, because the
  container has no network.

### What we still lack vs ARTEX

- A recording proxy for traffic that does not pass through our tools
  (bash in a container, external clients). Today we record every request
  the tools make.
- Cold-graph digests for very long runs (we bound the overview and keep the
  full graph on disk).
- Triage, retest, and duplicate detection inside the loop.
- A human chat / steer channel while a run is live.
- A browser with a debugging port so REA can attach to live pages.

## How to run

```bash
python3 run_engine.py --scope scope.arc-reactor.json \
  --url https://www.arc-reactor.app/ --out reports/engine-arc \
  --workers 2 --max-rounds 8 --max-minutes 30 --sandbox container

python3 run_engine.py --scope reports/smoke-scope.json \
  --url http://127.0.0.1:8799/ --out reports/engine-smoke --workers 2

python3 -m unittest tests.test_engine tests.test_traffic_sandbox
```
