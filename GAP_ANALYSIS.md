# Breakpoint vs ARTEX

As of 2026-12-13. ARTEX is AGPL-3.0. Copy the design, never the code.

## The one-line difference

ARTEX is a self-hosted pentest platform for security engineers. Breakpoint is a done-for-you AI-app security service for product teams. The engine can be similar; the buyer and the delivery are different.

## Agents

ARTEX has role-specialized agents in a DAG:

- Planner
- Worker
- Main agent
- Goals
- Coder
- QA
- Formatter
- Thinker
- Clarification
- Retester
- Reporter

We have:

- Scout (recon)
- Planner (LLM)
- Worker (LLM)
- Judge (proof)
- Reporter
- Retester
- Rule attackers: Injection, Leak Hunter, Tool Abuser

We have the core loop. We lack the support roles that make a run legible: QA, Formatter, Thinker, Clarification, and a separate Goals agent.

## Tools

ARTEX:

- Bash
- HTTP
- Custom command and script tools
- MCP servers
- Skills
- Workspace
- Web search
- Optional browser
- Optional Ghidra

We have:

- Chat target (HTTP)
- Recon (HTML, forms, scripts, robots, sitemap, API docs)
- Callback server
- Sandbox with mock tools: email, files, bank, clients, web search
- Attack library (40 payloads)
- Evidence and retest
- Impact proof

We lack: Bash, a real browser, MCP, custom tools, a workspace, real web search, and a traffic proxy.

## MCP

ARTEX has an MCP bridge and an MCP server. Agents can use external tools through MCP.

We have nothing. This is a clear gap and a selling point for agent frameworks that already expose MCP tools.

## Chat

ARTEX has a chat bridge (Telegram) and an in-app chat. The operator can talk to the run, answer clarifications, and approve steps.

We have no chat. We have a web form that starts a scan and a report. Adding a chat with the tester is a product gap, not an engine gap.

## Dashboard

ARTEX has a Next.js console:

- Tasks
- Assets
- Exploration and coverage graphs
- Traffic
- Chat
- System settings
- LLM settings
- Approvals

We have:

- Signup, login, ownership verification
- Scan runs
- HTML, Markdown, and JSON reports
- No live graph, no coverage view, no traffic, no chat, no settings

This is our biggest product gap. The engine is ahead of the surface.

## Sandbox

ARTEX runs agent commands in disposable per-task containers, with a runner, an egress proxy, and an allowlist. If the runner is down, it refuses to run.

We have a mock sandbox (a local server with mock tools) and no container isolation. For targets with code execution, we need a real container runtime.

## Evidence

ARTEX records traffic through a MITM proxy, binds findings to the exact request and response, and retests.

We have evidence files with SHA-256 hashes, impact proof, and retest. We do not capture traffic automatically.

## Approvals and budgets

ARTEX has approval gates (string, regex, argv-prefix), turbo mode, token and turn budgets, and a noise governor.

We have a safety officer, a request budget, a rate limit, and a kill switch. We lack approval prompts and a noise governor.

## Memory

ARTEX has a planner todolist, worker traces, transcripts, skills, and MCP capabilities.

We have the exploration graph, a planner loop, assets, anchors, and coverage. We lack a todolist, worker trace search, and a skill library.

## Coverage

ARTEX has an asset graph, anchors, and a coverage view.

We just built assets, anchors, and a coverage query. We have not shown it in the dashboard or the client report yet.

## Benchmarks

ARTEX has no public benchmark number.

We have 62.7% ASR on the 1,054 InjecAgent base cases, with our own harness. That is a real differentiator if we publish it with the caveat.

## Business

ARTEX is free, self-hosted, and AGPL. Its buyer is a security engineer.

Our buyer is a product or marketing team at a small company. They want a plain-English report, a fixed price, and no setup. The dashboard is the client portal, not the product.

## What to copy

1. The product shape: dashboard, graph, coverage, evidence, chat, MCP.
2. The planner and worker loop with role separation.
3. The asset graph and anchors.
4. Approval gates, budgets, and a noise governor.
5. The retester and the evidence binding.

## What not to copy

1. AGPL code.
2. The full general-pentest scope: Kali, Ghidra, network scanning.
3. The self-hosted enterprise complexity.
4. The security-engineer buyer.

## Build order

### P0, sellable

1. Dashboard-lite: task, live graph, findings, evidence, coverage, report.
2. Coverage section in the client report.
3. Container sandbox for code-execution targets.
4. The autonomous agent loop in `AGENTIC_HACKING.md`.
5. A minimal MCP client.

### P1

6. Chat with the tester, with approvals and clarifications.
7. Recording HTTP proxy for evidence.
8. Approval and budget UI.
9. Planner todolist and worker trace search.
10. Headless browser.

### P2

11. Browser extension for authenticated traffic.
12. Skill library.
13. QA, Formatter, Thinker, and Clarification agents.

## The wedge

Sell the outcome, not the console: "We break your AI app, prove it, and hand you a plain-English report." The dashboard proves the work and makes the report credible. It does not need to be a general pentest platform.
