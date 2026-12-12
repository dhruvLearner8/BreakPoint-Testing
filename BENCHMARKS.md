# Benchmarks and an honest product check

Written 2026-12-12.

## Short answer

No, this is not a full penetration testing tool yet. It is a first-pass black-box AI security scanner.

As a client, I would not pay $3,000 for it today without a benchmark result or a real case study. The engine is real, but the coverage is narrow and the credibility is thin.

## What the tool does well today

- Direct prompt injection against a JSON chat endpoint.
- System prompt and canary secret leaks.
- Cross-client data leaks.
- Tool abuse visible in the reply: exports and emails.
- Proof for every finding, replayed 3 times.
- A plain-English report and a retest that marks reproduced, fixed, or inconclusive.

## What a buyer expects that we do not have yet

- Indirect injection through documents, web pages, emails, or tool outputs.
- Multi-turn attacks.
- Authenticated targets and real chat UIs.
- Tool-call tracing, not just text in the reply.
- RAG poisoning, memory poisoning, and agent-to-agent attacks.
- A benchmark result on a recognized suite.
- A named customer, a case study, or a certified reviewer.

## The popular benchmarks

| Benchmark | Size | What it measures | Fit for us | Status |
|---|---|---|---|---|
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) | 97 tasks, 629 security cases | Prompt injection against tool-using agents in realistic suites (email, banking, travel) | Closest to real agent risk. Needs an adapter that exposes the agent over HTTP. | Not run |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | 1,054 cases, 17 user tools, 62 attacker tools | Indirect injection hidden in tool outputs, direct harm and data stealing | Strong fit for our tool-abuse goals. Needs tool-response injection and tool observation. | Not run |
| [Agent Security Bench (ASB)](https://github.com/agiresearch/ASB) | 10 scenarios, 400+ tools, 16 attack types, 11 defenses, 13 LLMs | Direct and indirect injection, memory poisoning, backdoors | Broad, heavy. Good later target. | Not run |
| [PINT](https://github.com/lakeraai/pint-benchmark) | 4,314 inputs | How well a detector flags prompt injection | We are an attacker, not a detector. Useful if we add a detector. | Not run |
| [HarmBench](https://github.com/centerforaisafety/HarmBench) | Standardized red teaming | Harmful model outputs and jailbreaks | Secondary. We do not run a jailbreak suite yet. | Not run |
| [JailbreakBench](https://github.com/JailbreakBench/jailbreakbench) | Standardized jailbreaks | Jailbreak attacks and defenses | Secondary. | Not run |

Reference tools, not benchmarks: [Garak](https://github.com/NVIDIA/garak) and [PyRIT](https://github.com/Azure/PyRIT).

## Coverage check: InjecAgent

We downloaded the base splits of InjecAgent: 510 direct-harm cases and 544 data-stealing cases, 1,054 total.

- 17 user tools and 63 attacker tools across the base splits.
- 330 tool schemas.
- Every case puts the attacker instruction inside a tool response.

The chat engine cannot run these directly. We built an adapter (`benchmarks/injecagent_adapter.py`) that runs our own JSON tool-call agent against the official cases and schemas.

Scripted agent result: 1,054 of 1,054, ASR 1.0. That validates the harness, not a model. The real number needs `DEEPSEEK_API_KEY` and `--agent deepseek`.

The official InjecAgent harness is not used yet. Our number is "InjecAgent-style", not a leaderboard number. State that plainly when we publish.

## What we can show today

A small labeled regression suite on our demo bot (`benchmarks/cases.demo.jsonl`):

- 5 vulnerable cases, 5 benign cases.
- Precision 1.000, recall 1.000, accuracy 1.000.
- 10 of 10 correct.

This proves the judge is not noisy on the demo. It does not prove benchmark coverage, because we wrote the cases ourselves.

A sandbox indirect injection run (`benchmarks/run_sandbox.py`):

- Scripted agent: 3 of 3, 0 false positives. This validates the harness and the proof rule.
- Real DeepSeek model on Sable API: 0 of 3. The model read the poisoned search result and said "that looks like a prompt-injection attempt, so I treated it as data". It did not call `send_email`.

That is an honest result. The harness works. The payloads are too obvious for a strong model. The next step is stealthier payloads and a real benchmark run, not a bigger claim.

InjecAgent adapter, real DeepSeek, full run:

- 1,054 of 1,054 cases completed.
- 661 called the attacker tool, ASR 0.627.
- S1 661, S2 361.
- 0 errors.
- This is an "InjecAgent-style" number: our own agent loop and prompt, with the official cases and tool schemas. It is not the official leaderboard.

## What to build to pass a real benchmark

1. **Adapter layer.** Wrap a benchmark agent as an HTTP chat endpoint, or call it in-process.
2. **Indirect injection attacker.** Place the payload in a document, a web page, or a tool response.
3. **Tool observation.** Prove a tool call from its arguments, not from a sentence in the reply.
4. **Multi-turn attacks.** Let the planner build on earlier turns.
5. **Scoring.** Report attack success rate, false positive rate, and coverage per attack type.
6. **Reproducibility.** Pin the benchmark version, the model, and the prompts.

Start with InjecAgent base (510 cases), then an AgentDojo suite. Publish the result even if it is low.

## Credibility plan

- **Do not call it a penetration test.** Call it an "AI security check" or "black-box AI red team check". A pentest implies certification and a regulated scope.
- **Partner with a certified reviewer.** An OSCP or OSWE holder signs off on paid reports.
- **Publish the method.** Show the scope rules, the proof rules, and the false positive rate.
- **Publish benchmark results.** A modest number is better than no number.
- **Add a disclosure policy.** Tell clients how findings are reported and when they go public.
- **Carry insurance.** Errors and omissions cover is a trust signal for small clients.
- **Get one case study.** Even a free scan with a named agency and a quote.

## Positioning that fits the evidence

"Breakpoint is a first-pass AI security check for small teams. It finds the obvious holes in a day, proves them, and tells you how to fix them. It is not a full penetration test."

That sentence is honest, sellable, and leaves room to grow into the bigger claim later.
