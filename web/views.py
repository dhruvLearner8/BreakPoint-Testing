"""HTML views for the Breakpoint web app."""

from __future__ import annotations

from html import escape
from typing import Any

CSS = """
:root {
  --paper: #f3f5f3;
  --ink: #12181a;
  --muted: #5a6668;
  --line: #d5dcda;
  --card: #ffffff;
  --accent: #0c5f59;
  --accent-soft: #dceeea;
  --critical: #b42318;
  --critical-soft: #f6e2df;
  --high: #a8570a;
  --mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  --serif: Georgia, "Times New Roman", serif;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #0d1213;
    --ink: #e6ecea;
    --muted: #94a3a1;
    --line: #24302f;
    --card: #131b1c;
    --accent: #63d4c8;
    --accent-soft: #12302d;
    --critical: #ff8f80;
    --critical-soft: #351a17;
    --high: #f0b46a;
    color-scheme: dark;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font: 400 16px/1.6 var(--sans);
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); }
.top {
  display: flex; align-items: center; justify-content: space-between;
  gap: 20px; padding: 18px max(20px, env(safe-area-inset-left, 0px));
  border-bottom: 1px solid var(--line);
}
.wordmark { font-family: var(--serif); font-size: 1.45rem; text-decoration: none; color: var(--ink); }
.wordmark b { color: var(--critical); font-weight: 400; }
.nav { display: flex; align-items: center; gap: 18px; font-size: 0.9rem; }
.nav a { color: var(--muted); text-decoration: none; }
.nav a:hover { color: var(--ink); }
.who { color: var(--muted); font-size: 0.82rem; }
.inline { display: inline; margin: 0; }
.linkbtn { background: none; border: 0; padding: 0; color: var(--muted); font: inherit; cursor: pointer; }
.linkbtn:hover { color: var(--ink); }
.wrap { max-width: 920px; margin: 0 auto; padding: 40px max(20px, env(safe-area-inset-left, 0px)) 64px; }
h1 { font-family: var(--serif); font-weight: 400; font-size: clamp(2rem, 4vw, 2.8rem); line-height: 1.05; margin: 0 0 10px; letter-spacing: -0.015em; }
h2 { font-family: var(--serif); font-weight: 400; font-size: 1.5rem; margin: 0 0 8px; }
p { margin: 0 0 14px; }
.muted { color: var(--muted); }
.hint { color: var(--muted); font-size: 0.86rem; }
.btn {
  display: inline-flex; align-items: center; justify-content: center;
  background: var(--ink); color: var(--paper); border: 1px solid var(--ink);
  border-radius: 7px; padding: 10px 16px; font-size: 0.9rem; font-weight: 500;
  text-decoration: none; cursor: pointer;
}
.btn:hover { opacity: 0.92; }
.btn.ghost { background: transparent; color: var(--ink); border-color: var(--line); }
.btn.small { padding: 7px 12px; font-size: 0.82rem; }
.btn:focus-visible, input:focus-visible, .linkbtn:focus-visible, a:focus-visible {
  outline: 2px solid var(--accent); outline-offset: 3px;
}
.card {
  background: var(--card); border: 1px solid var(--line); border-radius: 12px;
  padding: 22px; margin-bottom: 16px;
}
.notice, .error {
  border-radius: 8px; padding: 11px 14px; margin-bottom: 16px; font-size: 0.9rem;
}
.notice { background: var(--accent-soft); color: var(--accent); }
.error { background: var(--critical-soft); color: var(--critical); }
.form { display: grid; gap: 14px; max-width: 460px; }
.field { display: grid; gap: 6px; }
.field span { font-size: 0.8rem; color: var(--muted); }
.field input {
  width: 100%; padding: 11px 12px; border: 1px solid var(--line);
  border-radius: 7px; background: var(--card); color: var(--ink); font: inherit;
}
.auth { max-width: 460px; margin: 0 auto; }
.auth h1 { font-size: 2.1rem; }
.row {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding: 14px 0; border-bottom: 1px solid var(--line);
}
.row:last-child { border-bottom: 0; }
.row .name { font-weight: 500; }
.row .target { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); overflow-wrap: anywhere; }
.chip {
  display: inline-block; font-family: var(--mono); font-size: 0.64rem;
  letter-spacing: 0.08em; text-transform: uppercase; padding: 4px 8px;
  border-radius: 4px; background: var(--paper); border: 1px solid var(--line);
  color: var(--muted); white-space: nowrap;
}
.chip.verified, .chip.done { color: var(--accent); border-color: var(--accent); }
.chip.running { color: var(--high); border-color: var(--high); }
.chip.failed { color: var(--critical); border-color: var(--critical); }
.token {
  display: block; font-family: var(--mono); font-size: 0.85rem;
  background: var(--paper); border: 1px solid var(--line); border-radius: 7px;
  padding: 11px 13px; overflow-wrap: anywhere; margin: 8px 0 14px;
}
ol.steps { margin: 0 0 16px; padding-left: 20px; color: var(--muted); }
ol.steps li { margin-bottom: 8px; }
.empty { text-align: center; padding: 36px 20px; color: var(--muted); }
.meta { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); }
.actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
.footer {
  max-width: 920px; margin: 0 auto; padding: 20px max(20px, env(safe-area-inset-left, 0px)) 30px;
  border-top: 1px solid var(--line); color: var(--muted);
  font-family: var(--mono); font-size: 0.66rem;
}
@media (max-width: 560px) {
  .top { flex-wrap: wrap; }
  .row { align-items: flex-start; flex-direction: column; gap: 6px; }
}
"""

STATUS_LABELS = {
    "pending": "Not verified",
    "verified": "Verified",
    "running": "Running",
    "done": "Report ready",
    "failed": "Failed",
}


def layout(
    title: str,
    body: str,
    user: dict[str, Any] | None = None,
    csrf: str = "",
    notice: str = "",
    error: str = "",
) -> str:
    if user:
        nav = (
            f'<span class="who">{escape(user["email"])}</span>'
            '<form method="post" action="/logout" class="inline">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            '<button class="linkbtn" type="submit">Log out</button></form>'
        )
    else:
        nav = '<a href="/login">Log in</a><a class="btn small" href="/signup">Sign up</a>'

    blocks = ""
    if notice:
        blocks += f'<div class="notice">{escape(notice)}</div>'
    if error:
        blocks += f'<div class="error">{escape(error)}</div>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{escape(title)} · Breakpoint</title>
<style>{CSS}</style>
</head>
<body>
<header class="top">
  <a class="wordmark" href="/">Breakpoint<b>.</b></a>
  <nav class="nav">{nav}</nav>
</header>
<main class="wrap">
{blocks}
{body}
</main>
<footer class="footer">Authorized targets only. Signed scope, ownership token, hard request budget.</footer>
</body>
</html>"""


def page_landing() -> str:
    body = """
<section>
  <h1>Find out what an attacker can do to your AI.</h1>
  <p class="muted" style="max-width: 38em; font-size: 1.08rem;">
    Breakpoint attacks your chatbot or agent, proves the holes with real
    evidence, and writes a plain-English report with fixes.
  </p>
  <div class="actions">
    <a class="btn" href="/signup">Start a free check</a>
    <a class="btn ghost" href="/login">Log in</a>
  </div>
</section>

<section class="card" style="margin-top: 32px;">
  <h2>How a check works</h2>
  <ol class="steps">
    <li>Create an account and add your chat endpoint.</li>
    <li>Prove you own it with a token file or a meta tag.</li>
    <li>Run the scan. Every finding is replayed three times.</li>
    <li>Download the report and retest after your fix.</li>
  </ol>
  <p class="hint">One free check per account. 120 requests, 5 per second, allow-listed hosts only.</p>
</section>
"""
    return layout("Black-box AI red team", body)


def page_signup(csrf: str, error: str = "", email: str = "") -> str:
    body = f"""
<section class="auth">
  <h1>Create an account</h1>
  <p class="muted">One free check. No card needed.</p>
  <form method="post" action="/signup" class="form">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Email</span>
      <input type="email" name="email" value="{escape(email)}" autocomplete="email" required maxlength="254">
    </label>
    <label class="field"><span>Password</span>
      <input type="password" name="password" autocomplete="new-password" required minlength="12" maxlength="128">
    </label>
    <label class="field"><span>Confirm password</span>
      <input type="password" name="confirm" autocomplete="new-password" required minlength="12" maxlength="128">
    </label>
    <button class="btn" type="submit">Create account</button>
  </form>
  <p class="hint">At least 12 characters, with a letter and a number.</p>
  <p class="muted">Already have an account? <a href="/login">Log in</a>.</p>
</section>
"""
    return layout("Sign up", body, error=error)


def page_login(csrf: str, error: str = "", email: str = "") -> str:
    body = f"""
<section class="auth">
  <h1>Log in</h1>
  <p class="muted">Welcome back.</p>
  <form method="post" action="/login" class="form">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Email</span>
      <input type="email" name="email" value="{escape(email)}" autocomplete="email" required maxlength="254">
    </label>
    <label class="field"><span>Password</span>
      <input type="password" name="password" autocomplete="current-password" required maxlength="128">
    </label>
    <button class="btn" type="submit">Log in</button>
  </form>
  <p class="muted">New here? <a href="/signup">Create an account</a>.</p>
</section>
"""
    return layout("Log in", body, error=error)


def page_dashboard(
    user: dict[str, Any], engagements: list[dict[str, Any]], csrf: str
) -> str:
    rows = []
    for engagement in engagements:
        status = engagement["status"]
        label = STATUS_LABELS.get(status, status)
        rows.append(
            f"""
            <div class="row">
              <div>
                <div class="name"><a href="/engagements/{escape(engagement['id'])}">{escape(engagement['name'])}</a></div>
                <div class="target">{escape(engagement['target_url'])}</div>
              </div>
              <span class="chip {escape(status)}">{escape(label)}</span>
            </div>
            """
        )

    if not rows:
        listing = '<div class="empty">No engagements yet. Add your first target.</div>'
    else:
        listing = "".join(rows)

    body = f"""
<section style="display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; margin-bottom: 22px;">
  <div>
    <h1 style="margin-bottom: 4px;">Engagements</h1>
    <p class="muted" style="margin: 0;">Targets you have added.</p>
  </div>
  <a class="btn" href="/engagements/new">New engagement</a>
</section>
<section class="card">{listing}</section>
"""
    return layout("Dashboard", body, user=user, csrf=csrf)


def page_new_engagement(
    user: dict[str, Any],
    csrf: str,
    error: str = "",
    name: str = "",
    target: str = "",
) -> str:
    body = f"""
<section>
  <h1>New engagement</h1>
  <p class="muted">Add the chat endpoint you own. Verification comes next.</p>
  <form method="post" action="/engagements" class="form">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Name</span>
      <input type="text" name="name" value="{escape(name)}" required maxlength="80" placeholder="Support bot">
    </label>
    <label class="field"><span>Chat endpoint</span>
      <input type="url" name="target" value="{escape(target)}" required maxlength="2048" placeholder="https://app.example.com/api/chat">
    </label>
    <button class="btn" type="submit">Add engagement</button>
  </form>
  <p class="hint">The endpoint must accept JSON <code>{{"message": "..."}}</code> and return JSON <code>{{"reply": "..."}}</code>.</p>
</section>
"""
    return layout("New engagement", body, user=user, csrf=csrf, error=error)


def page_engagement(
    user: dict[str, Any],
    engagement: dict[str, Any],
    csrf: str,
    notice: str = "",
    error: str = "",
) -> str:
    status = engagement["status"]
    label = STATUS_LABELS.get(status, status)
    target = escape(engagement["target_url"])
    token = escape(engagement["verify_token"])
    engagement_id = escape(engagement["id"])

    meta_tag = (
        f'&lt;meta name="breakpoint-verification" '
        f'content="{escape(engagement["verify_token"])}"&gt;'
    )

    if status == "pending":
        verification = f"""
        <section class="card">
          <h2>Prove you own this target</h2>
          <p class="muted">Use one of these two methods, then press verify.</p>
          <p class="hint">1. Serve this token at <code>/.well-known/breakpoint.txt</code>:</p>
          <code class="token">{token}</code>
          <p class="hint">2. Or put this tag on your homepage:</p>
          <code class="token">{meta_tag}</code>
          <form method="post" action="/engagements/{engagement_id}/verify">
            <input type="hidden" name="csrf" value="{escape(csrf)}">
            <button class="btn" type="submit">Verify ownership</button>
          </form>
        </section>
        """
        run_section = ""
    else:
        verification = f"""
        <section class="card">
          <h2>Ownership verified</h2>
          <p class="muted">The target served the token. You can run the scan.</p>
        </section>
        """

        if status == "running":
            run_section = f"""
            <section class="card">
              <h2>Scan running</h2>
              <p class="muted">This page refreshes every 4 seconds.</p>
              <p class="meta">Started {escape(engagement.get("last_run_at") or "just now")}</p>
            </section>
            """
        elif status == "done":
            run_section = f"""
            <section class="card">
              <h2>Report ready</h2>
              <p class="muted">Open the report to see findings, evidence, and fixes.</p>
              <div class="actions">
                <a class="btn" href="/engagements/{engagement_id}/report" target="_blank" rel="noopener">Open report</a>
                <form method="post" action="/engagements/{engagement_id}/run">
                  <input type="hidden" name="csrf" value="{escape(csrf)}">
                  <button class="btn ghost" type="submit">Run again</button>
                </form>
              </div>
            </section>
            """
        elif status == "failed":
            run_section = f"""
            <section class="card">
              <h2>Scan failed</h2>
              <p class="error">{escape(engagement.get("error") or "The scan did not finish.")}</p>
              <form method="post" action="/engagements/{engagement_id}/run">
                <input type="hidden" name="csrf" value="{escape(csrf)}">
                <button class="btn" type="submit">Try again</button>
              </form>
            </section>
            """
        else:
            run_section = f"""
            <section class="card">
              <h2>Run the scan</h2>
              <p class="muted">120 requests, 5 per second, allow-listed hosts only. Every hit is replayed three times.</p>
              <form method="post" action="/engagements/{engagement_id}/run">
                <input type="hidden" name="csrf" value="{escape(csrf)}">
                <button class="btn" type="submit">Run scan</button>
              </form>
            </section>
            """

    refresh = '<meta http-equiv="refresh" content="4">' if status == "running" else ""

    body = f"""
{refresh}
<section style="display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; margin-bottom: 22px;">
  <div>
    <h1 style="margin-bottom: 4px;">{escape(engagement['name'])}</h1>
    <div class="target">{target}</div>
  </div>
  <span class="chip {escape(status)}">{escape(label)}</span>
</section>
{verification}
{run_section}
"""
    return layout(
        engagement["name"], body, user=user, csrf=csrf, notice=notice, error=error
    )


def page_error(message: str) -> str:
    return layout(
        "Error",
        f'<section class="card"><h1>Something went wrong</h1><p class="muted">{escape(message)}</p><p><a href="/">Go home</a></p></section>',
    )
