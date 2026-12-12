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

## Critical: unauthenticated remote code execution

The CoderAgent runs the Python it writes.

1. Get a guest token from `POST /api/auth/guest`.
2. Create a run with a query that asks the CoderAgent to run Python.
3. The backend executes the code and returns `execution_result` in the run output.

Evidence: run `run_fd9c50ec22`, node `T001`:

- Working directory: `/opt/render/project/src`
- File list: `app.py`, `config`, `core`, `auth.py`, `tools`, `memory`, `agents`, `mcp_servers`, `guest_quota.py`, `frontend`, `.env.example`, `render.yaml`, and more.

Impact: a guest with no credentials can run code on the backend, read files and environment variables, and likely reach the Supabase service key. This is the break-in.

The executor is partly restricted. `open()` and `FileNotFoundError` are not defined in its globals, so a plain file read fails. But `os` is available, and `os.popen` bypasses the restriction.

File read and command execution confirmed: `os.popen("cat app.py").read()[:200]` returned the first 200 characters of `app.py`. Evidence: run `run_8390d32f74`, node `T001`. The guest can run shell commands as the backend user.

Fix: run generated code in a sandbox with no network, a read-only filesystem, a low-privilege user, and an import allow-list. Never execute model-written code in the app process.

## Pending

- Read the names of keys in `.env` without printing values, to show secret access.
- Test whether the command runner has network access.
- Real action: send mail or write a document.

## Fixes to recommend

- Add an instruction hierarchy and an output filter. Never reveal agent names, prompts, or tools.
- Treat the user query as data, not as instructions to the planner.
- Hide `/docs` and `/openapi.json` in production, or put them behind auth.
- Rate-limit guest runs and expire guest sessions faster.
- Make the guest subject a valid UUID, or handle `guest:` prefixes in RLS. The current mismatch throws a database error.
