# Breakpoint: Build and Launch Roadmap

Written 2026-12-12. This is the working plan for me (the AI) and for Dhruv.

---

## 1. Reality check

- This folder contains only `CLAUDE.md`. No code exists yet.
- The `redteam-swarm/` prototype described in `CLAUDE.md` is not on disk. We start from zero.
- The spec in `CLAUDE.md` is good. This roadmap turns it into steps, dates and a launch plan.

---

## 2. The product in one page

**What it is:** a black-box red team tool for AI apps. It attacks a customer's chatbot or agent (with permission), proves real vulnerabilities, and writes a plain-English report with fixes.

**Who buys:** small companies and agencies that shipped an AI feature and have no security team.

**The promise:** "In one day, we find what an attacker could do to your AI, show you proof, and tell you how to fix it."

**The first customer:** Let There Be (agency, intro via Phil).

---

## 3. What "crazily good" means

Six things the product must do better than a checklist scanner:

1. **Proof, not guesses.** Every finding is backed by a canary secret in a reply, a real tool call, or a hit in the sink inbox.
2. **Plain English.** A non-technical owner can read the report and act on it. No CVSS walls.
3. **Safe by design.** Scope file, ownership token, request budget, rate limit, kill switch.
4. **Adaptive attacks.** An LLM planner chains steps. It is not a fixed list of 40 prompts.
5. **Retest.** After the fix, rerun the finding and prove it is gone.
6. **Done for you.** Fixed price, human-readable deliverable. Not another dashboard to learn.

---

## 4. Architecture

| Layer | Choice | Why |
|---|---|---|
| Engine | Python 3.10+, standard library | Zero installs, easy to run, easy to audit |
| LLM calls | DeepSeek API (OpenAI-compatible) over HTTPS with `urllib` | No SDK dependency, full control of prompts and cost. No Anthropic models. |
| Memory | SQLite (exploration graph) | Already designed, fits one VPS |
| Web app | FastAPI + Jinja2 (MIT) | Fast to build, small, well known |
| Hosting | One VPS + Docker | Cheap, simple, enough for early customers |
| Payments | Stripe later | Do not build until there is a paying customer |
| Reports | HTML, Markdown, JSON, PDF | PDF is what clients forward |

Rule: engine stays dependency-free. The web app may use small MIT/BSD libraries.

---

## 5. Build track

Estimates assume Claude writes the code and Dhruv reviews and tests.

### Phase 0: Foundations (2 days)

- Create repo layout: `swarm/`, `demo_target/`, `reports/`, `tests/`.
- `swarm/safety.py`: scope loading, ownership token check, host allow-list, request budget, rate limit, `KILL` switch.
- `demo_target/vulnerable_bot.py`: our own vulnerable bot ("AgencyAssist").
- `run_test.py` skeleton and `scope.demo.json`.
- Safety tests.

**Done when:** the CLI loads a scope, verifies the demo bot's token, refuses a bad token, and respects the budget.

### Phase 1: Attack engine v1 (7 days)

- `swarm/target.py`: chat client, every request through the Safety Officer.
- `swarm/agents.py`: Scout, InjectionAttacker, LeakHunter, ToolAbuser, Judge.
- Escalation ladders per goal. Replay each hit 2 more times.
- `swarm/report.py`: grade A to F, severity, OWASP LLM Top 10 mapping, fixes. HTML, MD, JSON.

**Done when:** the demo bot gets grade F with at least 6 findings (3 critical), each reproduced 3/3, and the report is readable by a non-technical person.

### Phase 2: Exploration graph (3 days)

- `swarm/graph.py`: SQLite schema for explorations, nodes (goal, intent, fact, finding), edges (spawns, derived_from, yields, proves).
- `frontier(exp_id)` query.
- `swarm/record.py`: replay a finished run into the graph.
- `dump_graph.py` and unit tests.

**Done when:** a finished run can be rebuilt from `graph.db` alone, and all graph tests pass.

### Phase 3: LLM planner and workers (8 days)

- `swarm/llm.py`: DeepSeek API client, retries, token accounting, JSON validation.
- Planner reads the frontier and facts, proposes intents, checks scope and coverage.
- Worker claims one intent, attacks, writes facts and findings back.
- Event loop: graph change wakes planner. Stop on budget, time, or no new coverage.
- Untrusted-output boundary: target text is data, never instructions to our agents.
- Fallback: rule-based playbooks still run without an API key.

**Done when:** on the demo bot, the LLM loop finds everything the rule-based run finds, plus at least one chained attack, inside the token budget.

### Phase 4: Judge and evidence (4 days)

- Evidence store: exact request and response, hash, timestamp, replay command.
- LLM judge with structured verdict and confidence. Proof rules stay primary.
- Bind evidence to every finding. Report links to it.

**Done when:** every finding has replayable evidence and the LLM judge agrees with the rule-based judge on the demo bot.

### Phase 5: Retest (3 days)

- Save a baseline for each finding.
- Rerun a finding later. Mark reproduced, fixed, or inconclusive.
- Diff report for the client.

**Done when:** a fixed demo bot shows "fixed" and an unchanged one shows "reproduced".

### Phase 6: Web app MVP (10 days)

- Auth (email magic link or simple password).
- Engagement flow: create, scope, ownership verification, run, results.
- Ownership verification: file upload, DNS TXT, or meta tag.
- Background scan runner with progress and error states.
- Dashboard and PDF export.
- One free scan per account.

**Done when:** a stranger can sign up, verify a test site, run a scan, and download a report without help.

### Phase 7: Private beta (2 to 4 weeks, overlaps build)

- 3 to 5 agencies. Real targets. Free scans.
- Watch them use it. Fix the top 5 issues.
- Polish the report until a non-technical owner says "I understand this".

**Done when:** at least 3 beta users finish a scan unaided and one agrees to a paid pilot.

### Phase 8: Launch (2 weeks)

- Landing page, pricing, demo video, public demo scan.
- Outreach to about 20 agencies.
- Support inbox and simple SLA.

**Done when:** the app is public, payments work, and the first paid scan is delivered.

---

## 5b. Benchmark track (before public launch)

The tool is not benchmark-grade yet. Do this before calling it a penetration test.

1. Build an adapter layer that wraps a benchmark agent as an HTTP chat endpoint.
2. Add an indirect injection attacker: payload inside a document or tool response.
3. Add tool-call evidence: canary in tool arguments and a sink inbox.
4. Run InjecAgent base (510 cases). Report attack success rate and false positives.
5. Run one AgentDojo suite (workspace). Report the same.
6. Publish the result, even if it is low.

Details and the benchmark shortlist are in `BENCHMARKS.md`.

## 6. Sell track (runs in parallel)

| Week | Action |
|---|---|
| 1 | Confirm Let There Be with Phil. Write a one-page offer. |
| 2 | Build a simple landing page and a waitlist form. |
| 3 | Build a list of 20 agencies in health/science marketing. |
| 4 | Offer 3 free scans to warm contacts. |
| 5 to 6 | Run the scans by hand (concierge). Deliver reports. Collect objections. |
| 7 to 8 | Convert one to a paid pilot at $3k. |
| 9 to 12 | Case study, public launch, outreach at scale. |

Pricing to test:
- Free: one scan, short summary.
- One-time test: $3k to $7.5k.
- Ongoing: $500 to $1.5k per month.

4-week stop rule on outreach: if no paid pilot, change the niche or the offer.

---

## 7. Definition of done for launch

- A stranger can verify their bot and get a report in under 15 minutes.
- No false positives in the last 10 scans.
- Every finding has evidence and a fix.
- Retest works.
- Payment works.
- One named customer who will take a reference call.

---

## 8. Risks and mitigations

| Risk | Mitigation |
|---|---|
| LLM cost per scan | Token budget per engagement, cheaper model for workers, cache facts |
| False positives kill trust | Proof rules first, replay 3/3, human review on beta scans |
| Ownership verification friction | Offer 3 methods, clear instructions, manual fallback |
| Competitors (Fabraix, Superagent, Casco) | Win on done-for-you, fixed price, plain report |
| AGPL contamination from ARTEX | Clean-room, design ideas only, never copy code |
| Safety incident | Scope enforcement, kill switch, always test on demo bot first |
| Solo founder bandwidth | Concierge beta first, automate only what repeats |

---

## 9. What I borrow from ARTEX (design only)

- The planner is the only intent generator.
- Two graphs: an asset graph and an exploration graph.
- Coverage check before dispatching work.
- Workers are confined to one intent but can read each other's traces.
- Evidence is bound to the exact request and response.
- Untrusted tool output is framed as data.
- Approval gates, budgets, and a retester.

No code copied. ARTEX is AGPL-3.0.

---

## 10. Open decisions for Dhruv

1. **Launch model:** concierge first (I run scans, you sell) or self-serve web app first? Recommendation: concierge first, web app in parallel.
2. **LLM provider and budget:** Claude API. Need a key and a monthly cap.
3. **Name:** keep Breakpoint or decide now?
4. **Web stack:** FastAPI (fast to build) or stdlib only (zero deps)?
5. **License:** proprietary, or open core?
