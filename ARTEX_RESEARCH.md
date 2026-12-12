# How ARTEX works

Source: `https://github.com/baarai/artex` (AGPL-3.0). Design ideas only. No code copied.

## One line

ARTEX is a self-hosted, LLM-driven pentest platform. A planner reads a graph of what is known, dispatches intents, workers run real tools, and every result is written back into the graph until the goal is proven.

## The loop

1. A graph change wakes the planner (debounced).
2. The planner reads a graph overview, coverage, and scope.
3. It dispatches zero to N intents into a frontier queue. Most wake-ups dispatch zero.
4. A worker claims one intent, fetches the assets, and runs tools.
5. The worker writes facts, assets, findings, and activity back to both graphs.
6. The write-back wakes the planner again.
7. The loop ends when `prove_goal` closes the task, or a budget stops it.

This is a closed feedback loop, not a chat interface over a scanner.

## The two graphs

- **Asset graph.** Shared across tasks, company-scoped: domains, subdomains, IPs, services, apps, endpoints. Deduplication and parent-child links are computed by the program; agents submit raw observations.
- **Exploration graph.** Per task: `goal`, `intent`, `fact`, `finding`, `hint`. Edges: `spawns`, `derived_from`, `yields`, `proves`.
- **Anchors.** `exploration_anchors(node_id, asset_id)` links exploration nodes to assets. This powers coverage: which assets were tested, and which were not.

The asset graph records what exists. The exploration graph records what was tried, what it produced, and why.

## Planner

- The planner is the only intent generator.
- It prefetches a `graph_overview`, coverage, and scope.
- It keeps a per-task todolist across wake-ups. Multi-step chains release the next step only when prerequisite facts exist.
- It can dispatch zero. That is normal when no new direction remains.

## Workers

- Each worker claims one intent and stays inside it.
- It fetches the raw assets for its `asset_ids`.
- It runs real tools: Bash, HTTP, Kali, custom commands, MCP tools.
- It writes facts, assets, findings, and per-step activity back into both graphs.
- It can search other workers' traces (`search_all_worker_traces`, `list_worker_traces`, `get_worker_trace`), so informal observations are reusable.

## Tools and memory

- Tools: Bash, HTTP, custom command and script tools, MCP servers, skills, a workspace, web search, an optional browser, and optional Ghidra tools.
- Memory: the planner's todolist, shared worker traces, transcripts, skills, and MCP capabilities.

## Evidence

- A recording MITM proxy listens on `:8788` with a generated CA.
- A browser extension captures authenticated traffic, including OTP and 2FA flows.
- Findings carry a proof level, verification status, and note.
- A finding is verified only when a bound proof and verbatim evidence quotes support it.
- Captured exchanges can be replayed.
- A dedicated retester re-runs findings and records "Still reproducible", "Fixed", or "Cannot confirm".

This is the same idea as our impact proof, but stronger: the proxy captures the exact traffic automatically.

## Sandbox and approvals

- `ARTEX_SANDBOX=required` is the default.
- Agent commands run in disposable per-task `artex-worker` containers launched by `artex-runner`.
- A per-task network and an HTTP/SOCKS5 egress allowlist proxy provide isolation.
- If the runner is unavailable, tasks are refused or paused. There is no local fallback.
- Approval gates use string, regex, or argv-prefix rules. Decisions are recorded as human, rule, model, system, or turbo.
- Other controls: scope and target gates, token and turn budgets, a target noise governor, and an untrusted-output boundary that frames tool results as data.

## Tech stack

- Go monolith, Next.js UI embedded with `go:embed`, PostgreSQL, Docker Compose.
- LLM providers: Anthropic, OpenAI-compatible endpoints, Ollama.
- License: AGPL-3.0. Derivative works must also be AGPL, including network-hosted modifications.

## What we can borrow (design only)

1. Event-driven planner and worker loop over the graph.
2. Dual graphs plus anchors for coverage.
3. A todolist for multi-step attack chains.
4. Worker trace search.
5. A recording proxy with automatic evidence binding.
6. A container sandbox that is required by default.
7. Approval gates, budgets, and a noise governor.
8. Untrusted-output framing.

## What we already have

- Exploration graph, planner and worker loop, evidence files, retest, sandbox with mock tools, impact proof.
- A real benchmark number: 62.7% ASR on the InjecAgent base cases.

## What we lack

- Asset graph and coverage anchors.
- A todolist for multi-step chains.
- Worker trace search.
- A recording proxy.
- A container sandbox for code execution.
- Approval gates and budgets.
- A coverage report for clients.

## What to build next

1. **Asset model and anchors.** Track the target, endpoints, tools, and data stores. Link findings to assets.
2. **Todolist.** Let the planner chain steps and release the next one when facts arrive.
3. **Recording HTTP proxy.** Capture every request and response as evidence, automatically.
4. **Container sandbox.** Run generated code and tools in a disposable container with no network by default.
5. **Coverage report.** Show what was tested and what was not.
6. **Approval gates and budgets.** Stop risky steps and cap cost.

## Business read

- ARTEX is a free, self-hosted tool for security engineers. AGPL.
- We sell a done-for-you AI check to product teams. Different buyer, different delivery.
- Borrow the design, never the code. Keep the niche: AI agents, plain-English report, no setup.
- ARTEX has no public benchmark number. Our 62.7% InjecAgent result is a real differentiator if we publish it with the caveat that it is our own harness.
