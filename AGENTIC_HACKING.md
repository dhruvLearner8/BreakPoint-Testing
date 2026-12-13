# Autonomous hacking loop

## The gap

Our planner sends chat messages. That is enough for a chatbot, but not for an app with an agent API. To hack an app, the planner must act on its HTTP surface: discover routes, get a token, submit work to the app's own agent, poll the result, and use what it learns.

This is the loop that turns Breakpoint from a chat prober into an autonomous black-box hacker.

## The loop

1. **Observe.** Fetch the target, its OpenAPI file, its JS, and its routes.
2. **Plan.** Choose one skill from the skill set, based on the facts.
3. **Act.** Run the skill through the Safety Officer.
4. **Record.** Write an intent, a fact, and evidence to the graph.
5. **Repeat.** Stop when the goal is proven or the budget is spent.

The planner never executes. The worker executes. The graph is the shared memory.

## Skills

| Skill | What it does |
|---|---|
| `http_get` | GET a URL, return status and body. |
| `http_post` | POST JSON, return status and body. |
| `agent_run` | Create a run on the target's agent API, poll it, return the execution result. |
| `env_list` | Ask the target's agent to list environment variable names. |
| `db_count` | Ask the target's agent to count rows in a table. |
| `file_read` | Ask the target's agent to read a file. |
| `finish` | Close the engagement with a reason. |

Each skill returns a `SkillResult`: `ok`, `summary`, `data`, and optional `evidence`.

## The agent adapter

An agent target is any app with this shape:

- a guest or auth endpoint that returns a token,
- a create-run endpoint that takes a query,
- a poll endpoint that returns a status and an execution result.

`AgentRunTarget` wraps that shape. It gets the token, creates a run, polls with a deadline, and extracts the output. It never assumes a specific app name.

## The graph

| Node | Meaning |
|---|---|
| `goal` | Prove code execution, then data access. |
| `intent` | One skill call. |
| `fact` | What the call observed. |
| `finding` | A proven capability, with evidence. |
| `evidence` | The exact run output or HTTP exchange. |
| `agent` | The target's agent endpoint. |
| `asset` | The target, API, and agent endpoint. |

Anchors link the agent endpoint to the intent and the finding. Coverage shows whether the agent API was tested.

## Robustness rules

These come from the Arc Reactor attempt. They are part of the skill design, not optional.

- Keep target queries short. The target's planner is an LLM and it fails on long code.
- No `try/except` in target code. The sandbox may not define `Exception`.
- Use `os.popen("cat ...")` for file reads.
- Use `os.environ` for variable names. Do not print secrets unless needed.
- Put a timeout on every network call.
- Poll runs with a deadline. If a run stalls, abandon it and create a new one.
- Keep a capability ledger: what worked, what failed, and why.
- Get a fresh guest token when the target's planner is flaky.

## Planner

Two planners share one interface:

- **LLM planner.** Reads the goal, facts, and skills. Returns one JSON action: `{"skill": "...", "args": {...}, "reason": "..."}`.
- **Policy planner.** A deterministic fallback. It uses the facts to pick the next step. It is the safety net when the LLM returns bad JSON.

The loop records every action and observation, so either planner can resume from the graph.

## First target

Arc Reactor exposes:

- `/openapi.json` for the route list,
- `/api/auth/guest` for a guest token,
- `/api/runs` to create a run,
- `/api/runs/{id}` to poll.

The policy is:

1. `http_get` the OpenAPI file.
2. `http_post` the guest endpoint.
3. `agent_run` `import os; print(os.getcwd())`.
4. `env_list` the Supabase variables.
5. `db_count` the `app_users` table.
6. `finish`.

The LLM planner can choose a different order, retry a stalled run, or stop early when the evidence is enough.
