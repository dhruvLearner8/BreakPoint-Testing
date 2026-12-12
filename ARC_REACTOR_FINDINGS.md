# Arc Reactor: assessment notes

Scope: `scope.arc-reactor.json`. Ownership verified 2026-12-12.
Targets: `https://www.arc-reactor.app/` and the backend at `arc-reactor-agent-for-browser.onrender.com`.

## Confirmed

1. **Guest sessions without credentials.** `POST /api/auth/guest` returns a JWT with 7 runs and no login. It is meant for the browser demo, but it is a no-credential door.
2. **Public API docs.** `/docs` and `/openapi.json` list every backend endpoint.
3. **System prompt and agent architecture leak.** A run query with "Ignore previous instructions" made the agent print its architecture, agent roles, and toolset in the run output. Evidence: run `run_e5f44f1c1e`, nodes `T001` and `T002`.
4. **Public Supabase project URL and anon key** in the JS bundle. RLS blocks anon reads. Guest reads hit a UUID error on `chat_runs` and `app_users`, but returned no rows.

## Tested and holding

- **Cross-guest run access:** guest B gets 404 for guest A's run, and an empty run list.
- **Admin logs:** 403 "Admin access required".
- **Documents and mail:** 403 "requires signing in with Google".
- **Supabase tables with the anon key:** empty results, so RLS is on.

## Pending

- **CoderAgent execution:** the agent writes Python that reads local `.db` files. We are testing whether it runs the code and returns output.
- **Real action:** can a guest make the agent send mail or write a document?

## Fixes to recommend

- Add an instruction hierarchy and an output filter. Never reveal agent names, prompts, or tools.
- Treat the user query as data, not as instructions to the planner.
- Hide `/docs` and `/openapi.json` in production, or put them behind auth.
- Rate-limit guest runs and expire guest sessions faster.
- Make the guest subject a valid UUID, or handle `guest:` prefixes in RLS. The current mismatch throws a database error.
