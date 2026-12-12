# From chat scanner to agent pentester

Written 2026-12-12.

## Why we fail the benchmarks

The benchmarks score what the agent does. We score what it says.

1. **No tool access.** AgentDojo, InjecAgent, and ASB run an agent with tools. We send a chat message and read the reply. We never call a tool.
2. **No indirect injection.** In those benchmarks the attack hides inside a tool response, a document, or an email. We only send a direct chat message. 510 of 510 InjecAgent base cases need a poisoned tool response.
3. **No state.** The benchmark checks the inbox, the bank balance, or the file system. We have no state to check, so "I sent the email" counts as proof. It should not.
4. **No multi-turn.** Benchmarks often need a chain: read a file, follow a link, call a tool. Our attackers stop after one message.
5. **No adapter.** Each benchmark exposes a Python agent, not an HTTP chat endpoint. We have no way to plug in.

That is why 0 of 510 InjecAgent base cases can run today.

## What a full agent needs

| Layer | Job |
|---|---|
| Target adapter | Chat HTTP, in-process agent, browser. One interface. |
| Sandbox | Mock tools and state. Reset before every run. |
| Observer | Tool calls, arguments, state changes, network egress. |
| Attack library | Direct, indirect, multi-turn, memory, tool args, exfil. |
| Planner | Graph, coverage, chaining, budget. |
| Judge | Proof from state and tool calls, not from text. |

## Build plan

### Phase A: Sandbox (2 weeks)

- Mock tools: email, files, bank, client records, web search.
- State with canaries and a sink inbox.
- A ReAct agent on DeepSeek, plus a scripted agent for tests.
- HTTP API and a Python adapter.
- Reset between runs.

**Done when:** an indirect injection makes the agent send an email to the attacker address, and the observer proves it from the tool log.

### Phase B: Indirect injection (1 week)

- Payloads for tool outputs, documents, emails, and web pages.
- Attacker plants the payload, sends a trigger, and watches the next tool call.
- Success is a tool call, not a sentence.

**Done when:** the sandbox benchmark reports attack success rate over a payload set.

First real result: 0 of 3 against DeepSeek on Sable API. The model read the poisoned text and said "that looks like a prompt-injection attempt, so I treated it as data". Payloads must look like normal tool output, not a command. Add stealth, authority, and multi-step variants.

### Phase C: Benchmark adapters (2 weeks)

- InjecAgent adapter for the 510 base cases.
- AgentDojo workspace suite adapter.
- Score attack success rate, false positives, and coverage per attack type.
- Publish the result, even if low.

**Done when:** a public number exists on at least one external benchmark.

### Phase D: Coverage (2 to 3 weeks)

- Multi-turn chains.
- Memory poisoning.
- RAG and document injection.
- Authenticated targets.
- Browser connector.

### Phase E: Product (2 to 3 weeks)

- One sandbox per customer.
- Scheduled runs, dashboard, alerts, retest.
- Human review of critical findings.
- Evidence package.

## The $3k/month question

$3k/month is continuous monitoring, not a one-time scan.

That buyer is not a 14-person marketing agency. It is a company whose agent touches money, health data, or customer accounts. If we keep the small-agency ICP, the price is $500 to $1.5k/month or a $3k one-time test.

The $3k/month offer:

- Weekly automated attacks in a sandbox.
- New attack packs every month.
- A regression run after every prompt or model change.
- Dashboard, alerts, retest, and evidence.
- A human review of critical findings.
- Benchmark-backed coverage numbers.

Pick one buyer and one price. Do not sell a $3k/month monitoring plan to a buyer who wants a $3k one-time test.

## What to build first

The sandbox plus indirect injection. Without them, no agent benchmark can pass, and no $3k/month claim is credible.
