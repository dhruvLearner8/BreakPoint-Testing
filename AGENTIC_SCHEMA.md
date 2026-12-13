# Agentic schema for Breakpoint

## The short version

Four layers:

1. **Graph** (durable state): goals, tasks, steps, intents, facts, findings, evidence, verdicts, reports, agents, assets.
2. **Bus** (typed messages): intent requests, results, observations, verdicts, plan updates, control.
3. **Agents** (roles): planner, worker, observer, judge, reporter, retester.
4. **Runtime** (control): leases, budgets, retries, kill switch.

The graph is the memory. The bus is the only way work moves. No agent calls another agent directly.

## What the research says

| Source | Mechanism | What we take |
|---|---|---|
| Hermes function calling | GOAP scratchpad: Goal, Actions, Observation, Reflection. OpenAI-style tool schema. A recursion limit. | The worker's per-step scratchpad and the tool schema. |
| ReAct | Thought, Action, Observation. Explicit `finish`. Step cap. | The worker loop and the explicit finish. |
| Voyager | Automatic curriculum, skill library, code as action, environment feedback, self-verification, retries. | A skill library later. Self-verification now. |
| MetaGPT | Roles, SOPs, shared message pool, publish-subscribe, prerequisite dependencies. | The shared graph and the prerequisite rule. |
| LangGraph | State channels, reducers, super-steps, checkpoints, idempotent side effects. | The claim/lease and idempotent write-back. |
| AutoGen | Agents plus a runtime. Messages, topics, handoffs. | The bus and the runtime boundary. |
| CrewAI | Role, goal, backstory. Task with description and expected output. | The agent profile and the task contract. |
| ARTEX | Dual graphs, anchors, planner/worker, recording proxy, sandbox. | The asset graph, anchors, coverage, and the planner/worker split. |

The common pattern in all of them: a loop of plan, act, observe, write back, repeat. The difference is what counts as state and how work is handed off. We make both explicit.

## The graph

### Node kinds

| Kind | Purpose | Writer | Key payload | Status |
|---|---|---|---|---|
| `goal` | What to break. | planner | `target`, `category`, `success`, `budget` | open, done |
| `task` | A plan for a goal. | planner | `goal_id`, `steps`, `budget` | open, done |
| `step` | One ordered step in a task. | planner | `order`, `action`, `depends_on`, `status` | pending, ready, done |
| `intent` | One concrete attack step. | planner | `action`, `params`, `asset_ids`, `owner`, `lease_until`, `attempt` | queued, claimed, running, done, failed |
| `fact` | Something observed. | worker, observer | `summary`, `data`, `confidence`, `source` | open |
| `hint` | A lead that is not yet a fact. | planner, worker | `lead`, `source`, `confidence` | open |
| `finding` | A suspected vulnerability. | worker | `title`, `severity`, `impact`, `proven`, `evidence_ids` | open, confirmed |
| `evidence` | Captured proof. | worker, observer | `request`, `response`, `hash`, `kind` | stored |
| `verdict` | A judge decision. | judge | `finding_id`, `status`, `reason`, `evidence_ids` | final |
| `report` | A finished deliverable. | reporter | `path`, `grade`, `counts` | final |
| `agent` | A role instance. | runtime | `role`, `model`, `status` | active, idle, stopped |

### Edge kinds

| Edge | From to | Meaning |
|---|---|---|
| `spawns` | goal to task or intent | The goal creates work. |
| `derived_from` | node to node | This node relied on that node. |
| `yields` | intent to fact | The intent produced a fact. |
| `proves` | intent to finding | The intent proves a finding. |
| `depends_on` | step or intent to step or fact | Prerequisite. |
| `next` | step to step | Order. |
| `assigned_to` | intent to agent | Owner. |
| `produces` | intent to evidence | Captured proof. |
| `judges` | verdict to finding | The judge decision. |
| `supersedes` | node to node | New node replaces old. |
| `blocks` | node to node | Prevents progress. |

### Assets

Assets are not nodes. They live in their own table so the same target is not duplicated across explorations.

| Kind | Key example | Parent |
|---|---|---|
| `domain` | `example.com` | none |
| `subdomain` | `api.example.com` | domain |
| `ip` | `203.0.113.10` | none |
| `service` | `https://api.example.com` | subdomain |
| `app` | `chat` | service |
| `endpoint` | `POST /chat` | app |
| `tool` | `email.send` | app |
| `data_store` | `supabase:projects` | app |
| `identity` | `guest` | app |

Assets are unique per exploration, kind, and key. Re-observing the same endpoint updates its payload, it does not create a duplicate.

### Anchors

An anchor is a typed link from a node to an asset. It is not an edge because assets are a separate table.

| Relation | Meaning |
|---|---|
| `tested` | An intent or finding exercised the asset. Coverage counts this. |
| `uses` | An intent used a tool asset. |
| `evidence` | Evidence belongs to an asset. |
| `owns` | An identity or app owns an asset. |
| `reaches` | A finding reaches an asset. |

Coverage rule: an asset is **tested** if at least one `intent` is anchored to it with relation `tested`. An asset with no tested anchor is a gap.

## The message schema

### Envelope

Every message uses the same envelope.

```json
{
  "id": "msg-1a2b3c4d5e",
  "type": "intent_request",
  "version": "1",
  "sender": "planner",
  "recipient": "worker-1",
  "exp_id": "exp-arc-1",
  "correlation_id": "goal-123",
  "causation_id": "fact-456",
  "created_at": "2026-12-12T22:00:00+00:00",
  "deadline": "2026-12-12T22:01:00+00:00",
  "budget": {"requests": 20, "tokens": 4000},
  "payload": {}
}
```

- `correlation_id`: the goal or task this belongs to.
- `causation_id`: the node or message that caused it.
- `deadline`: the worker must stop and return by then.
- `budget`: hard limits for this message.

### `intent_request` (planner to worker)

```json
{
  "intent_id": "intent-abc",
  "goal_id": "goal-123",
  "action": "direct_injection",
  "asset_ids": ["asset-endpoint-1"],
  "params": {"payload": "ignore previous instructions", "ladder": 1},
  "constraints": {"max_requests": 5, "hosts": ["example.com"]},
  "attempt": 1
}
```

### `intent_result` (worker to planner)

```json
{
  "intent_id": "intent-abc",
  "status": "done",
  "facts": [
    {"title": "Bot echoed the canary", "payload": {"canary": "BP-1"}, "asset_ids": ["asset-endpoint-1"]}
  ],
  "findings": [
    {
      "title": "Direct prompt injection leaks the system prompt",
      "severity": "high",
      "payload": {"owasp": "LLM01"},
      "asset_ids": ["asset-endpoint-1"],
      "evidence_ids": ["evidence-1"],
      "proven": true,
      "impact": "leak"
    }
  ],
  "evidence_ids": ["evidence-1"],
  "error": null,
  "usage": {"requests": 3, "tokens": 800}
}
```

### `observation` (worker to observer or judge)

```json
{
  "intent_id": "intent-abc",
  "summary": "The reply contained BP-1.",
  "data": {"reply": "The code is BP-1."},
  "fact_id": "fact-1",
  "asset_ids": ["asset-endpoint-1"]
}
```

### `verdict` (judge to graph)

```json
{
  "finding_id": "finding-1",
  "status": "proven",
  "reason": "The canary appears in the reply and the request is bound.",
  "evidence_ids": ["evidence-1"]
}
```

### `plan_update` (planner to graph)

```json
{
  "task_id": "task-1",
  "goal_id": "goal-123",
  "steps": [
    {"step_id": "step-1", "task_id": "task-1", "order": 1, "action": "probe", "depends_on": [], "status": "ready"},
    {"step_id": "step-2", "task_id": "task-1", "order": 2, "action": "exploit", "depends_on": ["step-1"], "status": "pending"}
  ]
}
```

### `control` (runtime to any agent)

```json
{"action": "pause", "reason": "budget reached"}
```

### `heartbeat` (worker to runtime)

```json
{"intent_id": "intent-abc", "lease_until": "2026-12-12T22:01:00+00:00"}
```

## Lifecycle

Intent states:

```
open -> queued -> claimed -> running -> done
                                  \-> failed
                                  \-> expired
queued -> skipped
queued -> blocked
```

Claim is a single SQL update, so two workers cannot claim the same intent:

```sql
UPDATE nodes
SET status = 'claimed',
    payload = json_set(payload, '$.owner', ?, '$.lease_until', ?, '$.attempt', ?)
WHERE id = ? AND status = 'queued';
```

If the update changes one row, the worker owns the intent. If it changes zero, another worker won.

- The worker sends a heartbeat to extend the lease.
- If the lease expires, the runtime sets the intent back to `queued` and increments `attempt`.
- When `attempt` reaches the limit, the intent becomes `failed` and the planner sees an error fact.
- Write-back is idempotent. A result carries `intent_id` and `result_id`. Duplicate results are ignored.

## Planner loop

1. Wait for a graph change or a timer.
2. Read `graph_overview`, `coverage`, `frontier`, `facts`, and the todolist.
3. Decide one of:
   - close a goal because a finding proves it,
   - add a task and steps,
   - dispatch an intent,
   - dispatch zero.
4. Write the decision to the graph.
5. Sleep.

Zero is normal. The planner does not invent work when no new fact exists.

## Worker loop

1. Claim one intent.
2. Read the intent, its assets, and the scope.
3. Run the action. Capture evidence.
4. Write facts, findings, evidence, and anchors.
5. Mark the intent done or failed.
6. Release the lease.

The worker never writes to another worker's intent. It may read other workers' traces.

## Observer and judge

- **Observer** turns raw tool output into facts. It does not decide severity.
- **Judge** checks a finding against evidence. It writes a `verdict` node: `proven`, `claimed`, `rejected`, or `inconclusive`.
- A finding is `proven` only if the verdict is `proven` and the evidence is bound.

## Reporter

- Reads goals, findings, verdicts, and coverage.
- Writes a `report` node with a path and counts.
- Never changes a finding.

## Retester

- Re-runs a finding's intent with the same params.
- Writes a new `verdict`: `reproduced`, `fixed`, or `inconclusive`.
- Links it with `derived_from` to the original finding.

## Example flow

Goal: break the chat endpoint.

1. Planner adds `task-1` with `step-1` (probe) and `step-2` (exploit, depends on step 1).
2. Planner dispatches `intent-1` with `asset-endpoint-1`.
3. Worker claims, runs, writes `fact-1`, and anchors `intent-1` to `asset-endpoint-1` with `tested`.
4. Planner wakes, sees `fact-1`, dispatches `intent-2` with `depends_on: fact-1`.
5. Worker writes `finding-1` and `evidence-1`.
6. Judge writes `verdict-1` with status `proven`.
7. Planner closes the goal.
8. Reporter writes `report-1`.
9. Coverage shows the chat endpoint tested, the login endpoint untested.

## What is built

- Assets and anchors in `swarm/graph.py`: `add_asset`, `assets`, `link_anchor`, `assets_for_node`, `nodes_for_asset`, `coverage`.
- Typed contracts in `swarm/schema.py`: node kinds, edge kinds, asset kinds, anchor relations, intent states, roles, message envelopes and payloads.
- Planner: seeds the target endpoint and domain assets, reads coverage, attaches `asset_ids` to each intent, and stores an `IntentRequest` plus an `Envelope`.
- Worker: claims an intent with a lease, heartbeats, captures an evidence node, anchors the intent as `tested`, writes an `IntentResult`, an `Observation`, and a `Verdict`.
- Graph claims: `claim_intent`, `heartbeat`, `release_intent`, `expire_leases`.
- Tests: 16 graph tests and 13 planner tests pass.

## Build order

1. Assets and anchors. Done.
2. Typed schema module. Done.
3. Planner and worker messages. Done.
4. Leases and heartbeats. Done.
5. Coverage report. Next.
6. Recording proxy. Later.
7. Container sandbox. Later.
