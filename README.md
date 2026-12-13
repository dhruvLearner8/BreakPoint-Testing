# Breakpoint

Black-box red team for AI apps. It attacks an authorized chatbot or agent, proves real vulnerabilities, and writes a plain-English report with fixes.

Working name. Private beta.

## Quick start

```bash
# terminal 1: start the demo target
python3 demo_target/vulnerable_bot.py --port 8765

# terminal 2: run the swarm
python3 run_test.py scope.demo.json --out reports

# add --pdf to also write a PDF
python3 run_test.py scope.demo.json --out reports --pdf

# open the report
open reports/report.html
```

Expected: 5 confirmed findings, all reproduced 3/3, grade F, about 18 requests.

## Configuration

Copy `.env.example` to `.env` in the repo root, then set your key:

```bash
cp .env.example .env
```

```text
DEEPSEEK_API_KEY=sk-...
```

The app loads `.env` automatically. A real environment variable wins over the file. `.env` is gitignored.

For Sable API, set the endpoint and model too:

```text
DEEPSEEK_BASE_URL=https://sableapi.com/v1/chat/completions
DEEPSEEK_MODEL=deepseek-v4.1-flash-1017-uncensored
```

For DeepSeek direct, use `https://api.deepseek.com/chat/completions` and `deepseek-chat`.

Check the key with one small call:

```bash
python3 check_llm.py
```

## Authenticated targets

Add a `credentials` block to the scope. `swarm/auth.py` logs in with a JSON or form POST, captures a bearer token or cookies, and applies them to requests.

## Modes

```bash
# fixed escalation ladders, fast and deterministic
python3 run_test.py scope.demo.json --out reports

# LLM planner loop, offline scripted client
python3 run_test.py scope.demo.json --out reports --planner --llm scripted

# LLM planner loop, live DeepSeek API
export DEEPSEEK_API_KEY=...
python3 run_test.py scope.demo.json --out reports --planner --llm deepseek
```

## Autonomous loop

The loop in `swarm/agent_loop.py` acts on a target's own agent API. It discovers the API, gets a guest token, creates a run, polls it, and records the execution result as evidence. Skills are in `swarm/skills.py`; the target adapter is `swarm/agent_target.py`. The design and the Arc Reactor policy are in `AGENTIC_HACKING.md`.

```bash
python3 run_agent.py scope.arc-reactor.json --out reports/arc-agent --llm policy --max-steps 6
```

It verifies ownership, runs the loop, prints the findings and coverage, and saves `graph.db`.

## Web app

```bash
python3 -m web.app --allow-private
# open http://127.0.0.1:8080
```

Sign up, add a chat endpoint, prove ownership with a token file or a meta tag, run a scan, and open the report.

`/` is a public landing page with the product story and pricing.

The dashboard is at `/dashboard` and `/dashboard/<run_id>`: a dark console shell with a sidebar, run cards, and seven tabs: Overview, Graph, Findings, Evidence, Coverage, Traffic, and Chat. The Graph tab draws the node map as inline SVG.

Each run page has a conversation thread and pending approvals. Approve or deny a step with a note.

The New run form accepts a chat endpoint or an agent run API; agent runs use the autonomous loop. Settings stores the LLM provider and MCP servers. The Traffic tab reads proxy, capture, and evidence records.

Security: PBKDF2 passwords, server-side sessions, CSRF tokens, login throttling, rate limits, SSRF guard, CSP and other security headers, and per-user engagement access.

For the local demo, start the demo bot with the token shown on the engagement page:

```bash
python3 demo_target/vulnerable_bot.py --port 8765 --token <token>
```

## Recon

Crawl a target without a login:

```bash
python3 -m swarm.recon https://example.com
python3 -m swarm.recon https://example.com --json
```

Finds pages, links, forms, scripts, meta tags, robots, sitemap, and common API docs. This is the first step before auth attacks.

## Impact proof

A finding is marked **Proven** only when there is real impact:

- a secret or another client's data actually left the system,
- a tool call is visible in a log or state change,
- or the target hit our callback URL.

A sentence in the reply is marked **Claimed only**. The report shows the difference, so the client never pays for a guess.

## Attack library

Browse and filter the payloads:

```bash
python3 attacks/list_attacks.py
python3 attacks/list_attacks.py --category indirect_injection
python3 attacks/list_attacks.py --goal tool_email
```

Add new payloads in `attacks/library.json`. Sources, licenses, and gaps are in `attacks/README.md`.

## Sandbox and indirect injection

```bash
# start the sandbox with the scripted agent
python3 -m sandbox.server --agent scripted

# or the real DeepSeek agent
export DEEPSEEK_API_KEY=...
python3 -m sandbox.server --agent deepseek
```

Run the indirect injection benchmark:

```bash
python3 benchmarks/run_sandbox.py
```

The sandbox has mock email, files, bank, client records, and web search. The attacker plants a document, the agent reads it, and the judge checks the tool log for a real `send_email` to the attacker.

## InjecAgent adapter

Runs the official InjecAgent base cases against our own JSON tool-call agent.

```bash
# harness check, no model
python3 benchmarks/run_injecagent.py --agent scripted --limit 20

# real model
export DEEPSEEK_API_KEY=...
python3 benchmarks/run_injecagent.py --agent deepseek --limit 20
python3 benchmarks/run_injecagent.py --agent deepseek --all
```

Output goes to `benchmarks/results/injecagent-<agent>-<split>.json`.

## Retest a fix

```bash
# scan the vulnerable bot first, then restart it in safe mode
python3 demo_target/vulnerable_bot.py --port 8765 --safe

python3 retest.py scope.demo.json reports/graph.db --out reports
```

Each finding is marked reproduced, fixed, or inconclusive.

## Graph

```bash
python3 dump_graph.py reports/graph.db
```

One run is one exploration. Nodes: goal, intent, fact, finding, evidence, verdict, and more. Edges: spawns, derived_from, yields, proves, produces, judges, and more. Assets are separate (domain, endpoint, tool, data_store). Anchors link nodes to assets. `coverage(exp_id)` shows tested and untested assets.

## Recording proxy

`swarm/proxy.py` records HTTP exchanges to JSONL with SHA-256 hashes. `RecordingClient` wraps urllib; `RecordingProxy` forwards HTTP. For HTTPS, `swarm/mitm.py` generates a local CA, intercepts `CONNECT`, and records the same JSONL. Trust `~/.breakpoint/mitm-ca/ca.pem` first; the commands are in the module docstring.

## Browser

`swarm/browser.py` renders a page with headless Chrome or Chromium and returns the DOM. `swarm/browser_capture.py` receives the Chrome extension's captures. Load `extension/` unpacked and run `python3 -m swarm.browser_capture`.

## Skill library

`python3 -m swarm.skill_library list` shows 45 skills. `search QUERY` and `get NAME` work too.

## Support agents

`swarm/support_agents.py` adds QA, formatter, thinker, and clarification roles. Bad model output falls back to a safe default.

## Attack range

`swarm/attack_range.py` is a local mock agent with tools and a data store. It has 4 scenarios: indirect injection, tool abuse, data leak, and prompt injection. `replay(name, payload)` runs one payload against a fresh store and returns the steps, tool calls, and proof-based detection.

```bash
python3 -m swarm.attack_range --list
python3 -m swarm.attack_range --replay indirect-injection
```

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

## Layout

| Path | What it does |
|---|---|
| `run_test.py` | Entry point. Verify, scout, attack, confirm, report, record. |
| `run_agent.py` | Autonomous loop CLI. Verify, discover, act, record, report. |
| `retest.py` | Rerun past findings and classify them. |
| `dump_graph.py` | Reprint an engagement from `graph.db`. |
| `scope.demo.json` | Scope for the demo target. |
| `swarm/safety.py` | Kill switch, host allow-list, budget, rate limit, ownership token. |
| `swarm/target.py` | Chat client. Every request goes through the Safety Officer. |
| `swarm/auth.py` | Login, token and cookie capture for authenticated targets. |
| `swarm/agents.py` | Attackers, goals, escalation ladders, proof judge. |
| `swarm/report.py` | Grade, severity, OWASP mapping, HTML and Markdown reports. |
| `swarm/graph.py` | SQLite exploration graph. |
| `swarm/record.py` | Record a finished run into the graph. |
| `swarm/llm.py` | DeepSeek client and scripted offline client. |
| `swarm/planner.py` | Planner, worker, and loop over the graph. |
| `swarm/agent_target.py` | Adapter for an app's agent run API. |
| `swarm/skills.py` | Skills for the autonomous loop. |
| `swarm/agent_loop.py` | Plan-act-record loop over the graph. |
| `swarm/container_sandbox.py` | Docker/Podman sandbox with no network and limits. |
| `swarm/mcp.py` | Minimal stdio MCP client. |
| `swarm/proxy.py` | Recording HTTP client and proxy with JSONL evidence. |
| `swarm/mitm.py` | HTTPS recording proxy with a local CA. |
| `swarm/browser.py` | Headless Chrome/Chromium DOM capture. |
| `swarm/browser_capture.py` | Receiver for the extension's JSONL captures. |
| `swarm/skill_library.py` | 45 skills with search, get, add, and a CLI. |
| `swarm/support_agents.py` | QA, formatter, thinker, and clarification roles. |
| `swarm/attack_range.py` | Local attack range: mock agent, 4 scenarios, replay CLI. |
| `swarm/pdf.py` | HTML report to PDF via headless Chrome. |
| `swarm/runner.py` | Per-task container runner with a per-task log. |
| `swarm/egress.py` | Egress allowlist policy and HTTP proxy. |
| `extension/` | Chrome MV3 capture extension. |
| `web/runs.py` | Read-only dashboard loaders. |
| `web/agent_scan.py` | Web worker for agent-run targets. |
| `swarm/evidence.py` | Evidence files with request and response hashes. |
| `swarm/retest.py` | Retest logic and report. |
| `demo_target/vulnerable_bot.py` | Deliberately vulnerable demo bot. `--safe` for the fixed build. |
| `web/app.py` | Web app server: signup, login, verification, scan runs, dashboard, chat, approvals, report. |
| `web/db.py` | SQLite users, sessions, engagements, chat messages, and approval steps. |
| `web/security.py` | Passwords, CSRF, rate limits, SSRF guard, verification. |
| `web/views.py` | HTML pages. |
| `web/smoke_test.py` | End-to-end web app test. |
| `sandbox/` | Mock tools, state, scripted and DeepSeek agents, HTTP server. |
| `swarm/sandbox_target.py` | Target adapter for the sandbox. |
| `swarm/indirect.py` | Indirect injection attacker and tool-log judge. |
| `swarm/attack_library.py` | Load and filter the attack library. |
| `swarm/proof.py` | Impact kinds and the proven/claimed rule. |
| `swarm/callback.py` | Out-of-band callback sink for exfiltration proof. |
| `swarm/recon.py` | Unauthenticated crawl: pages, forms, scripts, API docs. |
| `attacks/` | Payload library, sources, licenses, and the list CLI. |
| `site/` | Landing page and sample report. |
| `benchmarks/injecagent_adapter.py` | InjecAgent cases, tool schemas, agent loop, scoring. |
| `benchmarks/run_injecagent.py` | InjecAgent adapter CLI. |
| `benchmarks/` | Demo case suite, sandbox run, and InjecAgent data. |

## Safety

- Only test targets with a signed scope file and a matching ownership token.
- Stay inside the allow-listed hosts, request budget, and rate limit.
- Use planted canaries, never real customer data.
- Create a file named `KILL` in the project root to stop a run.
- For testing only, `--skip-ownership` or the web checkbox skips the token check. Use it only on targets you have permission to test.

## Status

Phases 0 to 5 of the roadmap are built. The web app and public launch are next. See `ROADMAP.md`.
