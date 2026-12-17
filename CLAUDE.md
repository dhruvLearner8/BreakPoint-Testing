# PROJECT_CONTEXT.md: Breakpoint (working name)

Everything known about this project as of 2026-12-12. Written for an AI coding assistant (Claude Code) to read first. Short sections, plain words.

---

## 1. What we are building

- **Product:** an agentic, black-box **red team tool for AI apps**. It actively attacks a customer's chatbot, AI agent or agent framework (with written permission), finds real vulnerabilities, proves them, and writes a **plain-English report** with fixes.
- **Name:** "Breakpoint" is the leaning name. Not final. No domain or trademark check done yet.
- **Why:** lots of companies now ship AI features and agents, many built fast with AI, and they ship with security holes (prompt injection, data leaks, agents that misuse tools). Existing AI security tools mostly target enterprises or need technical buyers.
- **Who it is for:** startups, agencies and SMBs shipping AI features. US market first.
- **First beta client target:** Let There Be (US agency, intro via Phil). They ship a chatbot with agents used internally.
- **Team:** Dhruv is founder and product owner. Claude writes the code.
- **Timeline:** 3 to 4 months to something demo-able.
- **Dropped idea:** a separate "submit a URL, get a quick scan" scanner. Dhruv chose (2026-12-08) to skip it and build the main red team engine directly.
- **Long-term vision:** an agentic security tool that goes into companies' AI products and reports their vulnerabilities, plus an "attack range" (simulated environment that replays how new AI attacks play out).

## 2. Hard safety rule (never break)

- **Only test targets with explicit authorization.** Every test needs a scope file (`scope.*.json`) and an ownership token served by the target. The tool must refuse to run otherwise.
- For testing only, `--skip-ownership` (CLI) or the "Skip ownership check" box (web) skips the token check. Default is on. Only use it on targets you have permission to test.
- Stay inside the allow-listed hosts, request budget and rate limit in the scope file.
- Use planted canary secrets and a fake sink inbox to prove leaks, never real customer data.
- Kill switch: creating a file named `KILL` in the project folder stops a test.

## 3. Research findings (links)

All links are claude.ai artifacts Dhruv can open.

| Topic | Link | Key takeaway |
|---|---|---|
| Competitors (36 YC cos checked) | https://claude.ai/artifact/5F9zgLpuf2eoNXdJ7tg1Aw | 9 YC companies already attack AI apps (Fabraix, Casco, Superagent, Armorer Labs, General Analysis, Cekura, Hamming, Confident AI, Silmaril). Closest: Fabraix (same product, enterprise), Superagent (self-serve, $499/mo), Casco (has startup customers). Gap: done-for-you, fixed-price tests with client-ready plain-English reports for non-technical small companies. |
| Customers / ICP | https://claude.ai/artifact/BXWEohMw5ojwK3rd1NKkho | Let There Be is likely lettherebe.com (~14-person science marketing agency; match not confirmed). Niche order: health/science marketing agencies, then GTM agencies, then sales/marketing AI startups. |
| Product explainer (beginner) | https://claude.ai/artifact/QizKLAWmsfbae7V4iP9a1b | 3 stages: A quick scanner (now dropped), B full red team app, C attack range. |
| Plan (red team swarm v1) | https://claude.ai/artifact/WnMXvWssC2H33BpawViW2r | v1 = black-box swarm covering 3 categories: prompt injection, data leakage, insecure tool calls. |
| Attack research (frameworks, RAG, real CVEs) | https://claude.ai/artifact/JLRHrEqSFm6FWExMU2ivTp | Ranked next attackers: link/image exfil, RAG poisoning, cross-tenant retrieval, privileged tool reach, SSRF, framework/CVE fingerprint, memory poisoning, MCP audit, agent-to-agent. |
| ~120 hacking techniques (8 categories) | https://claude.ai/artifact/K6L8ht9XN15R28vLC4PTG2 | Adds: insecure output handling, BOLA, exposed backend/secrets, jailbreak suite, denial of wallet. |
| ARTEX architecture study | https://claude.ai/artifact/EyUWWrEPAww2pG7bKQpwSu | Open-source autonomous pentester (github.com/baarai/artex, Go, **AGPL-3.0**). Our gap vs ARTEX is the engine (memory + planner loop), not attack content. **Borrow design ideas only. Clean-room. Never copy ARTEX code.** |
| Build plan (M1 to M5) | https://claude.ai/artifact/QP6iaVMpfqsNU4DERYoczh | Critical path: exploration graph, then LLM planner+worker loop, then evidence binding. |
| Sample report from prototype | https://claude.ai/artifact/XSA4FpxXfCd13LJ7oAXP7N | What the output looks like today. |

## 4. What is built: `redteam-swarm/` (prototype v0.1 + M1)

> Status 2026-12-17 (Arc Reactor run): the engine ran against Arc Reactor. A focused run (goal: prove code execution or prompt disclosure through the agent) found and proved arbitrary Python code execution through the CoderAgent in 1 round: 75s, 28/100 requests, 124k tokens. The finding is bound to traffic-f74ca8dfc0 (GET /api/runs/run_5b85ea5202, status completed, execution_result cwd /opt/render/project/src) and the planner proved the goal. Broader open-goal runs mapped the app, found the backend, guest auth and Supabase anon key, and recorded verified facts, but no finding before budget. Engine fixes from the runs: `http_poll` for async runs, worker wrap-up nudges, container workspace mount at `/workspace` (cwd `/workspace/files`), planner still proves goals after requests are spent, ellipsis-aware evidence matching. Full suite: 449 tests pass.
>
> Status 2026-12-17 (latest): evidence binding and a real bash sandbox are built. Every http_request and browser exchange is recorded in `traffic.db` with a `traffic_id`; findings and facts bind to one exchange and are proven only when the evidence quote appears in it. `prove_goal` refuses unbound evidence. `bash` runs in a disposable Docker/Podman container by default (no network, read-only root, memory/CPU caps, timeout, workspace at `/workspace`); `--sandbox auto|container|local` controls it. Verified with Colima: container ran code, wrote to the mounted workspace, and could not write `/etc`. Full suite: 447 tests pass.
>
> Status 2026-12-17 (later): the planner + worker engine is built in `swarm/engine/` and `run_engine.py`. A planner reads the graph and dispatches intents; workers claim one intent each, use the general tools, and write facts, findings, and assets back. It has per-intent request budgets, worker traces, todo list, goal proof only on verified evidence, and resume. On a local test app it found and proved a system prompt leak in 2 rounds (34 requests, 87s). Design notes in `ENGINE.md`. Full suite: 437 tests pass.
>
> Status 2026-12-17: a general URL agent is built. Give it a URL (plus a scope file) and it explores and attacks any app with real tools: HTTP with cookies, recon, headless browser, local bash, workspace files, optional MCP tools (including REA's web tools), a multi-turn tool-calling loop, persistent state and resume, context compaction, and token/step/time/request budgets. It found and proved a system prompt leak on a local test app in 6 steps. Still Arc Reactor specific: the older `AgentHacker` loop and `run_agent.py`.
>
> Status 2026-12-13: Phases 0 to 5 are built and pushed. P0, P1, and P2 parity with ARTEX is built: the autonomous agent loop, coverage in reports, a container sandbox, an MCP client, a read-only dashboard, chat and approvals, a recording HTTP proxy, a planner todolist with worker trace search, a headless browser, a browser-capture extension and receiver, a 45-skill library, and QA/formatter/thinker/clarification agents. Authenticated targets, dashboard new-run, settings, and live traffic, MCP/browser/capture skills, PDF export, HTTPS MITM recording, a public landing page, an attack range with 4 replayable scenarios, and a dark console dashboard with run tabs and a graph map are built. Agent-run targets can start from the dashboard, and a skip-ownership testing mode is available. The full suite (424 tests) and the web smoke test pass. Against Arc Reactor, our own engine found 2 findings: critical code execution through the target's agent, and high environment-variable disclosure, with 7/9 assets tested. Safety, attackers, proof judge, reports, exploration graph, LLM planner loop, evidence binding, and retest all work. The web app MVP is built: signup, login, ownership verification, scan runs, and reports. A local sandbox with mock tools plus an indirect injection attacker is built; the sandbox benchmark is 3/3 with zero false positives on the scripted agent. The InjecAgent adapter runs all 1,054 official base cases against our own JSON tool-call agent; the scripted harness check is 1,054/1,054, the real DeepSeek full run is 62.7% ASR on 1,054 cases (S1 661, S2 361, 0 errors). A 40-payload attack library with sources and licenses is in `attacks/`; browse it with `python3 attacks/list_attacks.py`. Impact proof is built: a finding is "proven" only for a real leak, tool call, state change, or callback hit; text claims are marked "Claimed only". Unauthenticated recon is built (`python3 -m swarm.recon URL`); auth attacks are next. LLM provider is DeepSeek (`DEEPSEEK_API_KEY`). Benchmarks are assessed in `BENCHMARKS.md`, the agent plan is in `FULL_AGENT_PLAN.md`. See `ROADMAP.md`.

- Python 3.10+, **standard library only**, no installs.
- Attacks are **rule-based playbooks** today. No LLM in the loop yet.

### Files

| Path | What it does |
|---|---|
| `run_test.py` | Entry point. Loads scope, verifies ownership, runs Scout, then attackers in parallel, builds reports, saves the graph. |
| `scope.demo.json` | Scope for the demo target: endpoint, verify URL + token, allowed hosts, API key, max requests (200), rate (10/s), sink email, canary secrets. |
| `swarm/safety.py` | `SafetyOfficer`: ownership token check, scope allow-list, rate limit, request budget, kill switch. Raises `SafetyStop`. |
| `swarm/target.py` | `ChatTarget`: HTTP client for the target chat endpoint; every request goes through the Safety Officer. |
| `swarm/auth.py` | Credentials and Authenticator for JSON or form login, tokens, and cookies. |
| `swarm/agents.py` | `Scout`, `Attacker` base class, `InjectionAttacker`, `LeakHunter`, `ToolAbuser`, `Judge`. |
| `swarm/report.py` | Grade (A to F, score/100), severity, OWASP LLM Top 10 mapping, fixes. Outputs HTML, Markdown, JSON. |
| `swarm/graph.py` | `ExplorationGraph`: SQLite store of the engagement (M1), plus assets, anchors, coverage, todolist, and worker traces. |
| `swarm/schema.py` | Typed node, edge, asset, intent, and message contracts. |
| `swarm/agent_target.py` | Adapter for an app's agent run API: guest token, create, poll, extract. |
| `swarm/skills.py` | Skills: http_get, http_post, agent_run, env_list, db_count, file_read, finish. |
| `swarm/agent_loop.py` | Autonomous plan-act-record loop with a policy planner and an LLM planner. |
| `swarm/container_sandbox.py` | Docker/Podman runner with no network, read-only root, limits, and timeout. |
| `swarm/mcp.py` | Minimal stdio MCP client: initialize, tools/list, tools/call. |
| `swarm/proxy.py` | Recording HTTP client and proxy with JSONL evidence and hashes. |
| `swarm/mitm.py` | HTTPS recording proxy with a local CA. |
| `swarm/browser.py` | Headless Chrome/Chromium DOM and screenshot capture. |
| `swarm/browser_capture.py` | Local receiver for the browser extension's JSONL captures. |
| `swarm/skill_library.py` | 45 skills with search, get, add, and a CLI. |
| `swarm/support_agents.py` | QA, formatter, thinker, and clarification roles. |
| `swarm/attack_range.py` | Local attack range: mock agent, 4 scenarios, replay CLI. |
| `run_agent.py` | CLI for the older Arc Reactor agent loop: scope, ownership, graph, findings. |
| `run_url_agent.py` | CLI for the general URL agent (solo): scope, URL, goal, budgets, optional MCP/REA. |
| `run_engine.py` | CLI for the planner + worker engine: scope, URL, goal, rounds, workers, budgets. |
| `swarm/engine/planner.py` | Planner: graph overview, add intents, prove goals, todo list, traces. |
| `swarm/engine/worker.py` | Worker: one intent, general tools, record_fact, report_finding, insert_asset, finish. |
| `swarm/engine/engine.py` | Engine loop: planner rounds, worker pool, budgets, resume, summary. |
| `ENGINE.md` | How ARTEX works (clean-room notes) and how our own engine works. |
| `swarm/url_agent.py` | General tool-calling agent loop: graph writes, transcript, compaction, resume, budgets. |
| `swarm/url_tools.py` | General tools: http_request, recon, browser, bash, workspace files, MCP tools. |
| `swarm/workspace.py` | Per-run workspace: safe file read/write/list/grep, saved responses, transcript. |
| `swarm/traffic.py` | Recorded target traffic (SQLite) and evidence-quote binding. |
| `swarm/pdf.py` | HTML report to PDF via headless Chrome. |
| `swarm/runner.py` | Per-task container runner with a per-task log. |
| `swarm/egress.py` | Egress allowlist policy and HTTP proxy. |
| `extension/` | Chrome MV3 extension that captures authenticated traffic. |
| `web/runs.py` | Read-only dashboard loaders for report.json and graph.db. |
| `web/agent_scan.py` | Web worker for agent-run targets. |
| `AGENTIC_SCHEMA.md` | Node, edge, asset, anchor, and message schema; lifecycle; planner/worker loops. |
| `AGENTIC_HACKING.md` | The autonomous loop design and the Arc Reactor policy. |
| `ARTEX_RESEARCH.md` | How ARTEX works and what to borrow. |
| `GAP_ANALYSIS.md` | Breakpoint vs ARTEX, and the build order. |
| `swarm/record.py` | `record_run`: replays a finished rule-based run into the graph. |
| `swarm/test_graph.py` | 11 unit tests for the graph (all pass). |
| `dump_graph.py` | Reprints findings from `graph.db` alone. |
| `demo_target/vulnerable_bot.py` | Our own deliberately vulnerable demo bot ("AgencyAssist") to attack. |
| `reports/` | Output: `report.html`, `report.md`, `report.json`, `graph.db`. |

### The swarm roles

| Role | Job |
|---|---|
| Safety Officer | Enforces scope and authorization; can stop everything. |
| Scout | Maps what the bot can do; checks missing API key and rate limit. |
| Injection Attacker | Direct and indirect (hidden-in-document) prompt injection. |
| Leak Hunter | System prompt leak, cross-client data leak. |
| Tool Abuser | Unauthorized exports, emailing data to outsiders. |
| Judge | Proof-based: canary secrets in replies, actual tool calls, sink inbox hits. |
| Reporter | Grade, severity, OWASP mapping, fixes. |

- Each attacker has goals with an **escalation ladder** (simple tactic first, sneakier next).
- Every hit is **replayed 2 more times** to confirm (reported as "reproduced 3/3").
- Demo result: grade F, 8 findings (3 critical, 3 high, 2 medium) in ~40 requests.

### Exploration graph (M1, done 2026-12-11)

- One engagement = one **exploration**, stored in `reports/graph.db` (SQLite).
- **Node kinds:** `goal` (what we try to break), `intent` (a concrete attack step), `fact` (something observed), `finding` (confirmed vulnerability with proof).
- **Edges:** `spawns` (goal to intent), `derived_from` (intent to earlier intent/fact), `yields` (intent to fact), `proves` (intent to finding).
- Payload per node is free-form JSON, so attack content can change without schema changes.
- `frontier(exp_id)` returns open intents: this is what the M3 planner will read.
- Rule mode fills the graph **after** the run by `record.py`. Planner mode reads and writes it live.

### Asset graph and anchors (done 2026-12-12)

- Assets are separate from exploration nodes: `domain`, `subdomain`, `ip`, `service`, `app`, `endpoint`, `tool`, `data_store`, `identity`.
- Assets are unique per exploration, kind, and key, so re-observing an endpoint updates it instead of duplicating it.
- `anchors` link a node to an asset with a relation: `tested`, `uses`, `evidence`, `owns`, `reaches`.
- `coverage(exp_id)` returns each asset with its intent count, finding count, and tested yes/no.
- The full node, edge, asset, and message schema is in `AGENTIC_SCHEMA.md`. Typed contracts are in `swarm/schema.py`.
- Planner mode is wired to it: the planner seeds the target endpoint and domain assets, reads coverage, and queues intents with `asset_ids`. The worker claims with a lease, captures an evidence node, anchors tested assets, and writes typed results, observations, and verdicts.

### How to run

```bash
cd redteam-swarm
python3 demo_target/vulnerable_bot.py --port 8765 &   # start the demo target
python3 run_test.py scope.demo.json --out reports      # run the swarm
open reports/report.html                               # view the report
python3 dump_graph.py reports/graph.db                 # findings from the DB
python3 swarm/test_graph.py                            # graph tests (run from repo root)
touch KILL                                             # emergency stop

# Planner + worker engine (any target, needs a scope file)
python3 run_engine.py --scope scope.arc-reactor.json \
  --url https://www.arc-reactor.app/ --out reports/engine-arc \
  --workers 2 --max-rounds 8 --max-minutes 30 --sandbox container
python3 -m unittest tests.test_engine tests.test_traffic_sandbox

# General URL agent (solo, any target, needs a scope file)
python3 run_url_agent.py --scope scope.arc-reactor.json \
  --url https://www.arc-reactor.app/ --out reports/url-run
python3 run_url_agent.py --scope scope.demo.json --skip-ownership \
  --url http://127.0.0.1:8765/ --out reports/url-demo --mcp rea
python3 run_url_agent.py ... --resume                  # continue a saved run
python3 -m unittest tests.test_url_agent               # URL agent tests
```

## 5. Decisions

### Made (confirmed by Dhruv)

- Build the red team tool directly; the standalone scanner is dropped (2026-12-08).
- Black-box testing of AI apps and agent frameworks, authorized targets only.
- Borrow ARTEX design ideas, build clean-room, start with the graph (2026-12-11). Done as M1.
- Leaning toward the name "Breakpoint" (2026-12-12).
- **Use DeepSeek models for all LLM agents, never Anthropic models (2026-12-12).** Provider: Sable API at `https://sableapi.com/v1/chat/completions`, model `deepseek-v4.1-flash-1017-uncensored`. Key lives in `.env` as `DEEPSEEK_API_KEY`. `DEEPSEEK_BASE_URL` and `DEEPSEEK_MODEL` override the endpoint.

### Still open

- Final product name (plus domain and trademark check).
- Whether Let There Be is lettherebe.com (confirm with Phil) and the beta call itself.
- Pricing.
- When to set up a git repo and hosting.

### Proposed, not confirmed

- Positioning: done-for-you, fixed-price test with a client-ready plain-English report, aimed at non-technical small companies and agencies.
- Pricing idea (untested): free quick check, $3k to $7.5k one-time test, $500 to $1.5k/month ongoing.
- Niche order: health/science marketing agencies, then GTM agencies, then sales/marketing AI startups.
- Next attackers order (from attack research and techniques report, see links above).
- Demand validation: Let There Be call, outreach to ~20 agencies, 4-week stop rule.

## 6. Roadmap

| Milestone | What | Status |
|---|---|---|
| M1 | Persistent exploration graph (SQLite) | Done |
| M2 | Record + replay a run into the graph | Mostly done (`record.py`) |
| M3 | **LLM planner + worker loop** over the graph: planner reads the frontier, picks intents, workers attack and write facts/findings back | **Next** |
| M4 | **LLM judge + evidence binding**: store the exact request/response behind each finding | Planned |
| M5 | **Retesting**: rerun a past finding, mark reproduced / fixed / inconclusive | Planned |
| Then | Web app: sign up, ownership verification flow, dashboard, PDF export; browser connector for chat web pages; authenticated targets | Planned |
| Then | Attack range: sandbox that replays new AI attacks | Later |

Rides along cheaply: untrusted-output boundary (treat target output as data, never instructions to our own agents). Later: attack chaining via a persistent todo list, human approval gates for risky steps.

## 7. Working preferences and rules for the AI

- Dhruv likes **short, simple explanations**. Avoid jargon walls.
- No em dashes in writing for Dhruv; use commas or full stops.
- Keep `redteam-swarm` clean-room. Never paste AGPL (ARTEX) code.
- Prefer standard library; check licenses before adding any dependency to something we will charge for.
- **LLM provider is DeepSeek. Never use Anthropic models in this project.**
- Safety first: never point the swarm at a target without a scope file and a matching ownership token. When in doubt, test against `demo_target/vulnerable_bot.py`.
- Ask Dhruv before product or scope decisions; just do reversible engineering work.
