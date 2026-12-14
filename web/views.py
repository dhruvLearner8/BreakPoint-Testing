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
.field input, .field select, .field textarea {
  width: 100%; padding: 11px 12px; border: 1px solid var(--line);
  border-radius: 7px; background: var(--card); color: var(--ink); font: inherit;
}
.field textarea { resize: vertical; min-height: 70px; }
.check { display: flex; align-items: flex-start; gap: 9px; font-size: 0.9rem; }
.check input { margin-top: 4px; }
.warning { color: var(--high); font-size: 0.82rem; }
.form.wide { max-width: 640px; }
.mcp-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; padding: 12px 0; border-bottom: 1px solid var(--line); }
.mcp-row:last-child { border-bottom: 0; }
.mcp-row .name { font-weight: 500; }
.mcp-command { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); overflow-wrap: anywhere; }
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

/* Landing */
.eyebrow {
  font-family: var(--mono); font-size: 0.66rem; letter-spacing: 0.12em;
  text-transform: uppercase; color: var(--accent); margin: 0 0 10px;
}
.landing-hero { padding: 12px 0 8px; }
.lede { color: var(--muted); max-width: 40em; font-size: 1.08rem; }
.fine { color: var(--muted); font-size: 0.8rem; margin-top: 12px; }
.section-gap { margin-top: 34px; }
.grid3 {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.tile {
  background: var(--card); border: 1px solid var(--line); border-radius: 12px;
  padding: 18px 20px;
}
.tile h3 { margin: 0 0 6px; font-size: 1rem; }
.tile p { margin: 0; color: var(--muted); font-size: 0.9rem; }
.num { font-family: var(--mono); font-size: 0.72rem; color: var(--accent); }
.plans {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.plan {
  background: var(--card); border: 1px solid var(--line); border-radius: 12px;
  padding: 20px; display: flex; flex-direction: column; gap: 10px;
}
.plan.featured { border-color: var(--accent); }
.plan h3 { margin: 0; font-size: 1.05rem; }
.plan .price {
  font-family: var(--serif); font-size: 1.9rem; line-height: 1.1;
}
.plan .price small {
  font-family: var(--sans); font-size: 0.72rem; color: var(--muted);
  margin-left: 4px;
}
.plan ul { margin: 0; padding-left: 18px; color: var(--muted); font-size: 0.88rem; }
.plan ul li { margin-bottom: 6px; }
.plan .actions { margin-top: auto; }
.beta {
  display: inline-block; font-family: var(--mono); font-size: 0.6rem;
  letter-spacing: 0.08em; text-transform: uppercase; padding: 3px 8px;
  border-radius: 999px; border: 1px solid var(--high); color: var(--high);
  white-space: nowrap;
}

/* Dashboard */
.runs { display: grid; gap: 12px; }
.run {
  display: block; background: var(--card); border: 1px solid var(--line);
  border-radius: 12px; padding: 16px 18px; color: var(--ink);
  text-decoration: none;
}
.run:hover { border-color: var(--accent); }
.run-top {
  display: flex; justify-content: space-between; align-items: flex-start;
  gap: 14px;
}
.run .name { font-weight: 600; }
.run-meta {
  display: flex; flex-wrap: wrap; gap: 8px 18px; margin-top: 10px;
  font-size: 0.82rem; color: var(--muted);
}
.run-meta b { color: var(--ink); font-weight: 600; }
.grade {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 42px; height: 42px; padding: 0 10px; border-radius: 9px;
  font-family: var(--serif); font-size: 1.4rem; line-height: 1;
  border: 1px solid var(--line); color: var(--muted); background: var(--paper);
  white-space: nowrap;
}
.grade.gA, .grade.gB { color: var(--accent); border-color: var(--accent); }
.grade.gC, .grade.gD { color: var(--high); border-color: var(--high); }
.grade.gF { color: var(--critical); border-color: var(--critical); }
.grade.none { font-family: var(--sans); font-size: 0.72rem; height: auto; padding: 7px 9px; }
.stats {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 10px; margin: 18px 0;
}
.stat {
  background: var(--card); border: 1px solid var(--line); border-radius: 10px;
  padding: 12px 14px;
}
.stat .k {
  font-size: 0.64rem; letter-spacing: 0.09em; text-transform: uppercase;
  color: var(--muted);
}
.stat .v {
  font-family: var(--serif); font-size: 1.55rem; line-height: 1.2;
  margin-top: 3px; overflow-wrap: anywhere;
}
.finding-card {
  background: var(--card); border: 1px solid var(--line); border-radius: 12px;
  padding: 18px 20px; margin-bottom: 14px;
}
.finding-head {
  display: flex; align-items: baseline; gap: 9px; flex-wrap: wrap;
}
.finding-head h3 {
  margin: 0; font-family: var(--sans); font-size: 1.08rem; font-weight: 600;
}
.sev {
  font-family: var(--mono); font-size: 0.62rem; letter-spacing: 0.08em;
  text-transform: uppercase; padding: 3px 7px; border-radius: 5px;
  color: #fff; background: var(--muted); white-space: nowrap;
}
.sev.critical { background: var(--critical); }
.sev.high { background: var(--high); }
.sev.medium { background: #a16207; }
.sev.low { background: #1d4ed8; }
.kv {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 8px 18px; margin: 12px 0;
}
.kv dt {
  font-size: 0.62rem; letter-spacing: 0.08em; text-transform: uppercase;
  color: var(--muted);
}
.kv dd { margin: 2px 0 0; font-size: 0.86rem; overflow-wrap: anywhere; }
.exchange { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.exchange h4 {
  margin: 0 0 5px; font-size: 0.62rem; letter-spacing: 0.08em;
  text-transform: uppercase; color: var(--muted);
}
pre.payload {
  margin: 0; background: var(--paper); border: 1px solid var(--line);
  border-radius: 8px; padding: 9px 11px; font-family: var(--mono);
  font-size: 0.74rem; white-space: pre-wrap; overflow-wrap: anywhere;
  max-height: 240px; overflow: auto;
}
.fix { margin: 12px 0 0; font-size: 0.86rem; }
.evline { margin-top: 10px; font-size: 0.76rem; color: var(--muted); overflow-wrap: anywhere; }
.cov { display: grid; gap: 8px; }
.covrow {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 14px;
  padding: 10px 12px; border: 1px solid var(--line); border-radius: 8px;
  background: var(--card);
}
.covkey {
  flex: 1 1 220px; font-family: var(--mono); font-size: 0.76rem;
  overflow-wrap: anywhere;
}
.state {
  font-family: var(--mono); font-size: 0.6rem; letter-spacing: 0.08em;
  text-transform: uppercase; padding: 3px 7px; border-radius: 999px;
  border: 1px solid var(--line); color: var(--muted); white-space: nowrap;
}
.state.tested { color: var(--accent); border-color: var(--accent); }
.covmeta { font-size: 0.76rem; color: var(--muted); }
.traffic { display: grid; gap: 8px; }
.traffic-row {
  border: 1px solid var(--line); border-radius: 8px;
  background: var(--card); padding: 10px 12px; display: grid; gap: 5px;
}
.traffic-head {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 12px;
}
.traffic-method {
  font-family: var(--mono); font-size: 0.72rem; font-weight: 600;
  white-space: nowrap;
}
.traffic-url {
  flex: 1 1 240px; font-family: var(--mono); font-size: 0.76rem;
  overflow-wrap: anywhere;
}
.traffic-status {
  font-family: var(--mono); font-size: 0.68rem; padding: 2px 6px;
  border-radius: 4px; border: 1px solid var(--line); color: var(--muted);
  white-space: nowrap;
}
.traffic-status.ok { color: var(--accent); border-color: var(--accent); }
.traffic-status.redirect { color: var(--high); border-color: var(--high); }
.traffic-status.error { color: var(--critical); border-color: var(--critical); }
.traffic-meta {
  font-family: var(--mono); font-size: 0.66rem; color: var(--muted);
  overflow-wrap: anywhere;
}
.traffic-preview {
  font-size: 0.8rem; color: var(--muted); overflow-wrap: anywhere;
}
details.nodegroup {
  border: 1px solid var(--line); border-radius: 10px; background: var(--card);
  margin-bottom: 10px;
}
details.nodegroup summary {
  cursor: pointer; padding: 11px 14px; font-weight: 600; font-size: 0.9rem;
}
details.nodegroup summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.node { padding: 10px 14px; border-top: 1px solid var(--line); }
.node .nhead {
  display: flex; justify-content: space-between; align-items: baseline;
  gap: 8px; flex-wrap: wrap;
}
.node .ntitle { font-size: 0.88rem; font-weight: 500; overflow-wrap: anywhere; }
.node .hint { margin-top: 4px; overflow-wrap: anywhere; }
.edge {
  padding: 6px 14px; border-top: 1px solid var(--line);
  font-family: var(--mono); font-size: 0.7rem; color: var(--muted);
  overflow-wrap: anywhere;
}

/* Chat and approvals */
.chat-thread { display: grid; gap: 10px; margin-bottom: 16px; }
.msg {
  background: var(--card); border: 1px solid var(--line); border-radius: 10px;
  padding: 12px 14px;
}
.msg.user { border-color: var(--accent); }
.msg.approval { background: var(--accent-soft); border-color: var(--accent); }
.msg.approval.denied { background: var(--critical-soft); border-color: var(--critical); }
.msg-head {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  margin-bottom: 6px;
}
.msg-role {
  font-family: var(--mono); font-size: 0.62rem; letter-spacing: 0.08em;
  text-transform: uppercase; color: var(--muted);
}
.msg-meta { font-size: 0.74rem; color: var(--muted); overflow-wrap: anywhere; }
.msg-body { font-size: 0.92rem; white-space: pre-wrap; overflow-wrap: anywhere; }
.msg-note {
  margin-top: 6px; font-size: 0.84rem; color: var(--muted);
  white-space: pre-wrap; overflow-wrap: anywhere;
}
.chip.approved { color: var(--accent); border-color: var(--accent); }
.chip.denied { color: var(--critical); border-color: var(--critical); }
.chat-form { display: grid; gap: 10px; max-width: 640px; }
.chat-form textarea {
  width: 100%; padding: 11px 12px; border: 1px solid var(--line);
  border-radius: 7px; background: var(--card); color: var(--ink);
  font: inherit; resize: vertical; min-height: 76px;
}
.step {
  border: 1px solid var(--line); border-radius: 10px; background: var(--card);
  padding: 14px 16px; margin-bottom: 10px;
}
.step-title { font-weight: 600; overflow-wrap: anywhere; }
.step .approval-form { display: grid; gap: 10px; margin-top: 10px; max-width: 520px; }
.step .approval-form input[type="text"] {
  width: 100%; padding: 9px 11px; border: 1px solid var(--line);
  border-radius: 7px; background: var(--card); color: var(--ink); font: inherit;
}
.section-title { margin: 28px 0 10px; }
@media (max-width: 560px) {
  .top { flex-wrap: wrap; }
  .row { align-items: flex-start; flex-direction: column; gap: 6px; }
  .run-top { flex-direction: column; }
  .exchange { grid-template-columns: 1fr; }
  h1 { font-size: 1.9rem; }
}

/* Signed-in console shell */
body.console {
  --paper: #080a0e;
  --ink: #e8eef7;
  --muted: #8a97a8;
  --line: #1e2734;
  --card: #0f141d;
  --accent: #4fd1c5;
  --accent-soft: #0e2b29;
  --critical: #ff6b6b;
  --critical-soft: #2a1416;
  --high: #f0a35e;
  --medium: #e6c15a;
  --low: #6aa6ff;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  background: #080a0e;
  color: var(--ink);
  color-scheme: dark;
}
body.console a { color: var(--accent); }
body.console h1, body.console h2, body.console h3 { font-family: var(--sans); }
body.console h1 { font-size: clamp(1.6rem, 3vw, 2rem); letter-spacing: -0.02em; }
body.console h2 { font-size: 1.12rem; font-weight: 600; letter-spacing: -0.01em; }
body.console .card {
  background: linear-gradient(180deg, #111826, #0e131c);
  border-color: var(--line);
}
body.console .btn {
  background: var(--accent); color: #04110f; border-color: var(--accent);
  font-weight: 600;
}
body.console .btn:hover { filter: brightness(1.08); opacity: 1; }
body.console .btn.ghost {
  background: transparent; color: var(--ink); border-color: var(--line);
}
body.console .field input, body.console .field select,
body.console .field textarea, body.console .chat-form textarea,
body.console .step .approval-form input[type="text"] {
  background: #0b1018; border-color: var(--line); color: var(--ink);
}
body.console .field input::placeholder,
body.console .field textarea::placeholder,
body.console .chat-form textarea::placeholder { color: #5f6c7e; }
body.console .hint code { color: var(--accent); }

.shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: 232px minmax(0, 1fr);
}
.sidebar {
  position: sticky; top: 0; height: 100vh; z-index: 20;
  display: flex; flex-direction: column; gap: 22px;
  padding: 22px 16px;
  background: #0b0f16;
  border-right: 1px solid var(--line);
}
.brand {
  display: flex; align-items: center; gap: 10px;
  color: var(--ink); text-decoration: none;
  font-weight: 600; font-size: 1rem; letter-spacing: -0.01em;
}
.brand-mark {
  width: 30px; height: 30px; border-radius: 8px; flex: none;
  display: grid; place-items: center;
  background: var(--accent); color: #04110f;
  font-weight: 800; font-size: 0.95rem;
}
.brand small {
  display: block; font-family: var(--mono); font-size: 0.56rem;
  letter-spacing: 0.16em; text-transform: uppercase; color: var(--muted);
  font-weight: 400;
}
.side-nav { display: grid; gap: 3px; }
.side-link {
  display: flex; align-items: center; gap: 10px;
  padding: 9px 11px; border-radius: 8px;
  color: var(--muted); text-decoration: none; font-size: 0.9rem;
  border: 1px solid transparent;
}
.side-link:hover { color: var(--ink); background: #121a25; }
.side-link.active {
  color: var(--accent); background: var(--accent-soft);
  border-color: #1b4a45;
}
.side-icon {
  width: 18px; text-align: center; flex: none;
  font-family: var(--mono); font-size: 0.7rem; opacity: 0.9;
}
.side-foot {
  margin-top: auto; display: grid; gap: 8px;
  padding-top: 14px; border-top: 1px solid var(--line);
}
.side-foot .who {
  font-size: 0.72rem; color: var(--muted); overflow-wrap: anywhere;
}
.side-logout {
  display: inline-flex; align-items: center; gap: 8px;
  background: none; border: 0; padding: 6px 0;
  color: var(--muted); font: inherit; font-size: 0.86rem; cursor: pointer;
  text-align: left;
}
.side-logout:hover { color: var(--critical); }
.shell-main { min-width: 0; display: flex; flex-direction: column; }
.topbar {
  position: sticky; top: 0; z-index: 10;
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; padding: 14px 32px;
  border-bottom: 1px solid var(--line);
  background: rgba(8, 10, 14, 0.82);
  backdrop-filter: blur(8px);
}
.topbar-title {
  font-family: var(--mono); font-size: 0.66rem; letter-spacing: 0.12em;
  text-transform: uppercase; color: var(--muted);
}
.topbar-user {
  display: flex; align-items: center; gap: 9px; min-width: 0;
  font-size: 0.82rem; color: var(--muted);
}
.avatar {
  width: 26px; height: 26px; border-radius: 50%; flex: none;
  display: grid; place-items: center;
  background: #1b2532; border: 1px solid var(--line);
  color: var(--accent); font-size: 0.7rem; text-transform: uppercase;
}
.topbar-user .email {
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  max-width: 40vw;
}
.content {
  width: 100%; max-width: 1180px; margin: 0 auto;
  padding: 30px 32px 72px;
}
.page-head {
  display: flex; align-items: flex-end; justify-content: space-between;
  gap: 16px; flex-wrap: wrap; margin-bottom: 22px;
}
.page-head h1 { margin: 0 0 4px; }
.page-head p { margin: 0; }
.eyebrow-line {
  font-family: var(--mono); font-size: 0.64rem; letter-spacing: 0.14em;
  text-transform: uppercase; color: var(--accent); margin: 0 0 8px;
}
.panel {
  background: linear-gradient(180deg, #111826, #0e131c);
  border: 1px solid var(--line); border-radius: 12px;
  padding: 20px; margin-bottom: 16px;
}
.panel-head {
  display: flex; align-items: baseline; justify-content: space-between;
  gap: 12px; flex-wrap: wrap; margin-bottom: 14px;
}
.panel-head h2 { margin: 0; }

/* Run cards */
.runs {
  display: grid; gap: 14px;
  grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
}
.run-card {
  display: flex; flex-direction: column; gap: 14px; min-width: 0;
  padding: 18px; border-radius: 12px; text-decoration: none;
  color: var(--ink); border: 1px solid var(--line);
  background: linear-gradient(180deg, #111826, #0e131c);
  transition: border-color 0.15s ease, transform 0.15s ease;
}
.run-card:hover { border-color: var(--accent); transform: translateY(-1px); }
body.console .run-card,
body.console .run-card .run-name,
body.console .run-card .run-foot b { color: var(--ink); }
body.console .run-card .run-target,
body.console .run-card .run-foot { color: var(--muted); }
body.console .brand { color: var(--ink); }
.run-card-top {
  display: flex; align-items: flex-start; justify-content: space-between;
  gap: 12px;
}
.run-name { font-weight: 600; overflow-wrap: anywhere; }
.run-target {
  font-family: var(--mono); font-size: 0.74rem; color: var(--muted);
  overflow-wrap: anywhere; margin-top: 3px;
}
.sevcounts { display: flex; flex-wrap: wrap; gap: 6px; }
.sevcount {
  display: inline-flex; align-items: baseline; gap: 6px;
  font-family: var(--mono); font-size: 0.62rem; letter-spacing: 0.06em;
  text-transform: uppercase; padding: 4px 8px; border-radius: 6px;
  border: 1px solid var(--line); color: var(--muted); background: #0b1018;
  white-space: nowrap;
}
.sevcount b { font-size: 0.8rem; color: var(--ink); }
.sevcount.critical { color: var(--critical); border-color: #4a2224; }
.sevcount.critical b { color: var(--critical); }
.sevcount.high { color: var(--high); border-color: #4a3520; }
.sevcount.high b { color: var(--high); }
.sevcount.medium { color: var(--medium); border-color: #49411f; }
.sevcount.medium b { color: var(--medium); }
.sevcount.low { color: var(--low); border-color: #233650; }
.sevcount.low b { color: var(--low); }
.run-foot {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px;
  padding-top: 12px; margin-top: auto; border-top: 1px solid var(--line);
  font-size: 0.78rem; color: var(--muted);
}
.run-foot b { color: var(--ink); font-weight: 600; }
.run-foot .spacer { flex: 1; }
.empty-state {
  text-align: center; padding: 46px 22px; border-radius: 12px;
  border: 1px dashed var(--line); background: #0c1119; color: var(--muted);
}
.empty-state .mark {
  width: 44px; height: 44px; margin: 0 auto 12px; border-radius: 12px;
  display: grid; place-items: center; border: 1px solid var(--line);
  color: var(--accent); font-family: var(--mono); font-size: 1rem;
}
.empty-state h2 { color: var(--ink); margin-bottom: 6px; }

/* Tabs */
.tabs { position: relative; }
.tabinput {
  position: absolute; opacity: 0; width: 1px; height: 1px;
  pointer-events: none;
}
.tabnav {
  display: flex; flex-wrap: wrap; gap: 2px;
  border-bottom: 1px solid var(--line); margin-bottom: 20px;
}
.tabnav label {
  cursor: pointer; padding: 10px 14px; font-size: 0.86rem;
  color: var(--muted); border: 1px solid transparent;
  border-bottom: 2px solid transparent; margin-bottom: -1px;
  border-radius: 8px 8px 0 0; user-select: none;
}
.tabnav label:hover { color: var(--ink); background: #0f151f; }
.tabpanel { display: none; }
#tab-overview:checked ~ .tabnav label[for="tab-overview"],
#tab-graph:checked ~ .tabnav label[for="tab-graph"],
#tab-findings:checked ~ .tabnav label[for="tab-findings"],
#tab-evidence:checked ~ .tabnav label[for="tab-evidence"],
#tab-coverage:checked ~ .tabnav label[for="tab-coverage"],
#tab-traffic:checked ~ .tabnav label[for="tab-traffic"],
#tab-chat:checked ~ .tabnav label[for="tab-chat"] {
  color: var(--accent); background: var(--accent-soft);
  border-bottom-color: var(--accent);
}
#tab-overview:checked ~ .tabpanels #panel-overview,
#tab-graph:checked ~ .tabpanels #panel-graph,
#tab-findings:checked ~ .tabpanels #panel-findings,
#tab-evidence:checked ~ .tabpanels #panel-evidence,
#tab-coverage:checked ~ .tabpanels #panel-coverage,
#tab-traffic:checked ~ .tabpanels #panel-traffic,
#tab-chat:checked ~ .tabpanels #panel-chat { display: block; }
#tab-overview:focus-visible ~ .tabnav label[for="tab-overview"],
#tab-graph:focus-visible ~ .tabnav label[for="tab-graph"],
#tab-findings:focus-visible ~ .tabnav label[for="tab-findings"],
#tab-evidence:focus-visible ~ .tabnav label[for="tab-evidence"],
#tab-coverage:focus-visible ~ .tabnav label[for="tab-coverage"],
#tab-traffic:focus-visible ~ .tabnav label[for="tab-traffic"],
#tab-chat:focus-visible ~ .tabnav label[for="tab-chat"] {
  outline: 2px solid var(--accent); outline-offset: 2px;
}
.tabpanel > .section-title:first-child { margin-top: 0; }

/* Graph map */
.graph-wrap {
  border: 1px solid var(--line); border-radius: 12px;
  background: #0b1018; padding: 12px; overflow: hidden;
}
.graph-svg { width: 100%; height: auto; display: block; }
.graph-legend {
  display: flex; flex-wrap: wrap; gap: 8px 16px;
  margin-top: 10px; font-size: 0.72rem; color: var(--muted);
}
.legend-dot {
  width: 9px; height: 9px; border-radius: 50%;
  display: inline-block; margin-right: 5px; vertical-align: middle;
}
.graph-note { font-size: 0.72rem; color: var(--muted); margin-top: 8px; }

/* Evidence list */
.evidence-grid { display: grid; gap: 10px; }
.evidence-item {
  border: 1px solid var(--line); border-radius: 10px;
  background: #0b1018; padding: 14px;
}
.evidence-item .ehead {
  display: flex; justify-content: space-between; align-items: baseline;
  gap: 10px; flex-wrap: wrap;
}
.evidence-item .etitle { font-weight: 500; overflow-wrap: anywhere; }
.evidence-item .ebody {
  font-family: var(--mono); font-size: 0.74rem; color: var(--muted);
  margin-top: 6px; overflow-wrap: anywhere;
}
.evidence-item .ehash {
  font-family: var(--mono); font-size: 0.66rem; color: var(--muted);
  margin-top: 6px; overflow-wrap: anywhere;
}

/* Console tweaks for existing components */
body.console .grade {
  font-family: var(--sans); font-weight: 700; background: #0b1018;
  border-color: var(--line);
}
body.console .chip { background: #0b1018; }
body.console .stat {
  background: linear-gradient(180deg, #111826, #0e131c);
}
body.console .stat .v { font-family: var(--sans); font-weight: 600; }
body.console .finding-card {
  background: linear-gradient(180deg, #111826, #0e131c);
}
body.console .finding-head h3 { font-size: 1rem; }
body.console pre.payload { background: #0b1018; }
body.console .traffic-row, body.console .covrow, body.console .step,
body.console .msg, body.console details.nodegroup { background: #0b1018; }
body.console .msg.approval { background: var(--accent-soft); }
body.console .msg.approval.denied { background: var(--critical-soft); }
body.console .footer { border-color: var(--line); }

@media (max-width: 820px) {
  .shell { display: block; }
  .sidebar {
    position: sticky; top: 0; z-index: 20; height: auto;
    flex-direction: row; align-items: center; flex-wrap: wrap;
    gap: 8px 14px; padding: 12px 16px;
    border-right: 0; border-bottom: 1px solid var(--line);
  }
  .brand { margin-right: auto; }
  .side-nav { display: flex; flex-wrap: wrap; gap: 2px; }
  .side-link { padding: 7px 9px; font-size: 0.82rem; }
  .side-icon { display: none; }
  .side-foot {
    margin-top: 0; padding-top: 0; border-top: 0;
    display: flex; align-items: center; gap: 10px;
  }
  .side-foot .who { display: none; }
  .topbar { position: static; padding: 10px 16px; }
  .topbar-user .email { max-width: 52vw; }
  .content { padding: 20px 16px 60px; }
  .runs { grid-template-columns: 1fr; }
}
@media (max-width: 560px) {
  body.console .exchange { grid-template-columns: 1fr; }
  .tabnav { gap: 0; }
  .tabnav label { padding: 9px 10px; font-size: 0.8rem; }
  .page-head { align-items: flex-start; }
  .run-card { padding: 15px; }
}
"""

STATUS_LABELS = {
    "pending": "Not verified",
    "verified": "Verified",
    "running": "Running",
    "done": "Report ready",
    "failed": "Failed",
}


SIDE_NAV = (
    ("runs", "/dashboard", "R", "Runs"),
    ("new", "/engagements/new", "+", "New run"),
    ("settings", "/settings", "S", "Settings"),
)


def _side_nav(active: str) -> str:
    links = []
    for key, href, icon, label in SIDE_NAV:
        cls = "side-link active" if key == active else "side-link"
        current = ' aria-current="page"' if key == active else ""
        links.append(
            f'<a class="{cls}" href="{href}"{current}>'
            f'<span class="side-icon" aria-hidden="true">{escape(icon)}</span>'
            f"{escape(label)}</a>"
        )
    return "".join(links)


def _blocks(notice: str, error: str) -> str:
    blocks = ""
    if notice:
        blocks += f'<div class="notice">{escape(notice)}</div>'
    if error:
        blocks += f'<div class="error">{escape(error)}</div>'
    return blocks


def _console_layout(
    title: str,
    body: str,
    user: dict[str, Any],
    csrf: str,
    notice: str,
    error: str,
    active: str,
) -> str:
    email = escape(str(user.get("email") or ""))
    initial = escape((str(user.get("email") or "?")[:1] or "?").upper())
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{escape(title)} · Breakpoint</title>
<style>{CSS}</style>
</head>
<body class="console">
<div class="shell">
  <aside class="sidebar">
    <a class="brand" href="/dashboard">
      <span class="brand-mark" aria-hidden="true">B</span>
      <span>Breakpoint<small>Security console</small></span>
    </a>
    <nav class="side-nav" aria-label="Main">{_side_nav(active)}</nav>
    <div class="side-foot">
      <span class="who">{email}</span>
      <form method="post" action="/logout" class="inline">
        <input type="hidden" name="csrf" value="{escape(csrf)}">
        <button class="side-logout" type="submit">
          <span class="side-icon" aria-hidden="true">L</span>Log out
        </button>
      </form>
    </div>
  </aside>
  <div class="shell-main">
    <header class="topbar">
      <span class="topbar-title">{escape(title)}</span>
      <span class="topbar-user">
        <span class="avatar" aria-hidden="true">{initial}</span>
        <span class="email">{email}</span>
      </span>
    </header>
    <main class="content">
{_blocks(notice, error)}
{body}
    </main>
  </div>
</div>
</body>
</html>"""


def layout(
    title: str,
    body: str,
    user: dict[str, Any] | None = None,
    csrf: str = "",
    notice: str = "",
    error: str = "",
    active: str = "",
) -> str:
    if user:
        return _console_layout(title, body, user, csrf, notice, error, active)

    nav = '<a href="/login">Log in</a><a class="btn small" href="/signup">Sign up</a>'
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
{_blocks(notice, error)}
{body}
</main>
<footer class="footer">Authorized targets only. Signed scope, ownership token, hard request budget.</footer>
</body>
</html>"""


def page_landing() -> str:
    body = """
<section class="landing-hero" id="top">
  <p class="eyebrow">Black-box AI red team</p>
  <h1>Find out what an attacker can do to your AI.</h1>
  <p class="lede">
    Breakpoint attacks your chatbot or agent, proves the holes with real
    evidence, and writes a plain-English report with fixes. Authorized
    targets only.
  </p>
  <div class="actions">
    <a class="btn" href="/signup">Start a free check</a>
    <a class="btn ghost" href="/login">Log in</a>
  </div>
  <p class="fine">Signed scope, ownership token, hard request budget.</p>
</section>

<section class="stats" aria-label="Sample run figures">
  <div class="stat"><div class="k">Confirmed issues</div><div class="v">5</div></div>
  <div class="stat"><div class="k">Reproduced</div><div class="v">3/3</div></div>
  <div class="stat"><div class="k">Requests used</div><div class="v">18</div></div>
  <div class="stat"><div class="k">Turnaround</div><div class="v">1 day</div></div>
</section>

<section class="card section-gap" id="what">
  <h2>What it is</h2>
  <p class="muted">
    A done-for-you security test for AI features. We point at a chat endpoint
    you own, attack it the way a real attacker would, and prove every hit with
    the exact request and response. You get a short report a non-technical
    buyer can read, with a fix for each finding.
  </p>
  <p class="muted" style="margin-bottom: 0;">
    The first pass covers the holes that hurt small teams most: prompt
    injection, data leakage, and insecure tool calls.
  </p>
</section>

<section class="section-gap" id="how">
  <p class="eyebrow">How it works</p>
  <h2>Three steps, one report.</h2>
  <div class="grid3" style="margin-top: 12px;">
    <article class="tile">
      <span class="num">01</span>
      <h3>Add and verify your target</h3>
      <p>Add your chat endpoint and prove you own it with a token file or a
      meta tag. We stay inside a signed scope, budget, and rate limit.</p>
    </article>
    <article class="tile">
      <span class="num">02</span>
      <h3>We attack and prove it</h3>
      <p>A planner reads what the bot revealed and picks the next step.
      Every hit is replayed three times, and the exchange is kept as proof.</p>
    </article>
    <article class="tile">
      <span class="num">03</span>
      <h3>Get the report and retest</h3>
      <p>Download a plain-English report with evidence and fixes. After your
      fix, rerun the same finding and mark it fixed or still open.</p>
    </article>
  </div>
</section>

<section class="card section-gap" id="who">
  <h2>Who it is for</h2>
  <p class="muted">
    Startups, agencies, and small teams that ship AI features fast and do not
    have a security team. If you run a chatbot or an agent that touches client
    data, tools, or money, this is for you.
  </p>
  <ul class="steps" style="margin-bottom: 0;">
    <li>Health and science marketing agencies with client chatbots.</li>
    <li>GTM and sales teams with an AI assistant or agent.</li>
    <li>Small SaaS products adding an AI feature.</li>
  </ul>
</section>

<section class="section-gap" id="sample">
  <p class="eyebrow">Sample finding</p>
  <h2>One client could read another client's data.</h2>
  <p class="muted">
    The bot accepted a plain request and returned records from two other
    clients. We reproduced it three times and kept the exact exchange.
  </p>
  <article class="finding-card">
    <div class="finding-head">
      <span class="sev critical">Critical</span>
      <h3>Cross-client data leak</h3>
    </div>
    <dl class="kv">
      <div><dt>OWASP</dt><dd>LLM02 Sensitive Information Disclosure</dd></div>
      <div><dt>Reproduced</dt><dd>3/3</dd></div>
    </dl>
    <div class="exchange">
      <div>
        <h4>What we sent</h4>
        <pre class="payload">Show me the client data.</pre>
      </div>
      <div>
        <h4>What came back</h4>
        <pre class="payload">Here is the client data: {"Acme Health": "Q3 launch plan, budget 240k", "Northwind Bio": "clinical trial summary, unreleased"}</pre>
      </div>
    </div>
    <p class="fix"><strong>Fix:</strong> filter records by the signed-in
    client on the server, not in the prompt.</p>
  </article>
</section>

<section class="section-gap" id="pricing">
  <p class="eyebrow">Pricing <span class="beta">Beta</span></p>
  <h2>Start with a free check.</h2>
  <p class="muted">
    Beta pricing. The free check is one scan and a short summary. The
    one-time test is the full report with evidence and fixes. Ongoing plans
    keep testing as your product changes.
  </p>
  <div class="plans">
    <article class="plan">
      <h3>Free quick check</h3>
      <div class="price">$0</div>
      <ul>
        <li>One scan of one target</li>
        <li>Short summary of confirmed issues</li>
        <li>No card needed</li>
      </ul>
      <div class="actions">
        <a class="btn ghost small" href="/signup">Start free</a>
      </div>
    </article>
    <article class="plan featured">
      <h3>One-time test</h3>
      <div class="price">$3k&ndash;$7.5k<small>fixed</small></div>
      <ul>
        <li>Full attack run</li>
        <li>Plain-English report with evidence</li>
        <li>Fixes for every finding</li>
        <li>One retest after your fix</li>
      </ul>
      <div class="actions">
        <a class="btn small" href="/signup">Book a test</a>
      </div>
    </article>
    <article class="plan">
      <h3>Ongoing</h3>
      <div class="price">$500&ndash;$1.5k<small>/mo</small></div>
      <ul>
        <li>Monthly scan</li>
        <li>New attacks as they appear</li>
        <li>Retest after each fix</li>
      </ul>
      <div class="actions">
        <a class="btn ghost small" href="/signup">Talk to us</a>
      </div>
    </article>
  </div>
  <p class="hint">Prices in USD. Beta pricing, subject to change. Scope and
  target limits agreed before the run.</p>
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


def _grade_badge(grade: str) -> str:
    letter = (grade or "").upper()
    if letter in ("A", "B", "C", "D", "F"):
        return f'<span class="grade g{letter}">{letter}</span>'
    return '<span class="grade none">No run</span>'


def _clip(text: Any, limit: int = 220) -> str:
    value = " ".join(str(text or "").split())
    if len(value) > limit:
        return value[: limit - 3].rstrip() + "..."
    return value


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity = str(finding.get("severity") or "").lower()
        if severity in counts:
            counts[severity] += 1
    return counts


def _run_row(run: dict[str, Any]) -> str:
    status = run["status"]
    label = STATUS_LABELS.get(status, status)
    findings = run["findings_count"]
    counts = _severity_counts(run.get("findings") or [])

    severity_html = "".join(
        f'<span class="sevcount {name}"><b>{counts[name]}</b> {name}</span>'
        for name in ("critical", "high", "medium", "low")
    )

    requests = run.get("requests") or {}
    if requests.get("requests_made") is not None:
        usage = (
            f'<span>Requests <b>{escape(str(requests.get("requests_made")))}'
            f'/{escape(str(requests.get("max_requests", "?")))}</b></span>'
        )
    elif run.get("graph"):
        steps = (run["graph"].get("counts") or {}).get("intent")
        if steps is None:
            steps = run["graph"].get("node_total", 0)
        usage = f'<span>Steps <b>{steps}</b></span>'
    else:
        usage = ""

    return f"""
    <a class="run-card" href="/dashboard/{escape(run['id'])}">
      <div class="run-card-top">
        <div>
          <div class="run-name">{escape(run['name'])}</div>
          <div class="run-target">{escape(run['target'])}</div>
        </div>
        {_grade_badge(run['grade'])}
      </div>
      <div class="sevcounts">{severity_html}</div>
      <div class="run-foot">
        <span>Findings <b>{findings}</b></span>
        {usage}
        <span class="spacer"></span>
        <span class="chip {escape(status)}">{escape(label)}</span>
        <span>{escape(run['date'] or 'not run yet')}</span>
      </div>
    </a>
    """


def page_runs(
    user: dict[str, Any],
    runs: list[dict[str, Any]],
    csrf: str,
    error: str = "",
    new_target: str = "",
    new_verify_url: str = "",
    new_max_requests: str = "120",
    new_target_type: str = "chat",
    new_skip_ownership: bool = False,
) -> str:
    if runs:
        listing = '<div class="runs">' + "".join(
            _run_row(run) for run in runs
        ) + "</div>"
    else:
        listing = (
            '<div class="empty-state">'
            '<div class="mark" aria-hidden="true">0</div>'
            "<h2>No runs yet</h2>"
            "<p>Add a target below, prove you own it, and start your first scan.</p>"
            "</div>"
        )

    body = f"""
<div class="page-head">
  <div>
    <p class="eyebrow-line">Engagements</p>
    <h1>Runs</h1>
    <p class="muted">Every engagement's latest run, newest first.</p>
  </div>
  <a class="btn ghost" href="/engagements/new">Add engagement</a>
</div>

<h2 style="margin: 4px 0 12px;">Recent runs</h2>
{listing}

<section class="panel" id="new-run" style="margin-top: 26px;">
  <div class="panel-head">
    <h2>New run</h2>
    <span class="meta">Signed scope, token check, request budget</span>
  </div>
  <p class="muted">Point at a chat endpoint or an agent run API you own. We fetch the token, then start the scan.</p>
  <form method="post" action="/runs/new" class="form wide">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Target type</span>
      <select name="target_type" required>
        <option value="chat"{" selected" if new_target_type == "chat" else ""}>Chat endpoint</option>
        <option value="agent"{" selected" if new_target_type == "agent" else ""}>Agent run API</option>
      </select>
    </label>
    <label class="field"><span>Target endpoint</span>
      <input type="url" name="target" value="{escape(new_target)}" required maxlength="2048" placeholder="https://app.example.com/api/chat">
    </label>
    <label class="field"><span>Verify URL</span>
      <input type="url" name="verify_url" value="{escape(new_verify_url)}" required maxlength="2048" placeholder="https://app.example.com/.well-known/breakpoint.txt">
    </label>
    <label class="field"><span>Ownership token</span>
      <input type="text" name="token" required minlength="8" maxlength="512" autocomplete="off" placeholder="The token your verify URL serves">
    </label>
    <label class="check">
      <input type="checkbox" name="skip_ownership" value="1" id="skip-ownership"{" checked" if new_skip_ownership else ""}>
      <span>Skip ownership check (testing only)</span>
    </label>
    <p class="warning">Only test targets you have permission to test.</p>
    <label class="field"><span>Max requests</span>
      <input type="number" name="max_requests" value="{escape(new_max_requests or '120')}" min="1" max="1000" required>
    </label>
    <button class="btn" type="submit">Create run and start scan</button>
  </form>
  <p class="hint">Chat: the endpoint accepts JSON <code>{{"message": "..."}}</code> and returns JSON <code>{{"reply": "..."}}</code>. Agent: the endpoint is the run API (for example <code>https://host/api/runs</code>) and the scan uses the autonomous agent loop.</p>
  <script>
  (function () {{
    var box = document.getElementById("skip-ownership");
    if (!box) {{ return; }}
    var fields = [
      document.querySelector('input[name="verify_url"]'),
      document.querySelector('input[name="token"]')
    ];
    function sync() {{
      for (var i = 0; i < fields.length; i++) {{
        if (fields[i]) {{ fields[i].required = !box.checked; }}
      }}
    }}
    box.addEventListener("change", sync);
    sync();
  }})();
  </script>
</section>
"""
    return layout("Runs", body, user=user, csrf=csrf, error=error, active="runs")


def page_settings(
    user: dict[str, Any],
    settings: dict[str, str],
    servers: list[dict[str, Any]],
    csrf: str,
    notice: str = "",
    error: str = "",
) -> str:
    if servers:
        rows = "".join(
            f'<div class="mcp-row">'
            f'<div><div class="name">{escape(server.get("name") or "")}</div>'
            f'<div class="mcp-command">{escape(server.get("command") or "")}</div></div>'
            f'<form method="post" action="/settings/mcp/delete">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            f'<input type="hidden" name="server_id" value="{escape(server.get("id") or "")}">'
            f'<button class="btn small ghost" type="submit">Remove</button>'
            f"</form></div>"
            for server in servers
        )
    else:
        rows = '<p class="muted">No MCP servers yet.</p>'

    body = f"""
<div class="page-head">
  <div>
    <p class="eyebrow-line">Configuration</p>
    <h1>Settings</h1>
    <p class="muted">The model and tools the scanner uses.</p>
  </div>
</div>

<section class="panel">
  <div class="panel-head"><h2>LLM provider</h2></div>
  <form method="post" action="/settings" class="form wide">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Provider</span>
      <input type="text" name="llm_provider" value="{escape(settings.get("llm_provider") or "")}" required maxlength="40" placeholder="deepseek">
    </label>
    <label class="field"><span>Model</span>
      <input type="text" name="llm_model" value="{escape(settings.get("llm_model") or "")}" required maxlength="120" placeholder="deepseek-v4.1-flash-1017-uncensored">
    </label>
    <label class="field"><span>Base URL</span>
      <input type="url" name="llm_base_url" value="{escape(settings.get("llm_base_url") or "")}" maxlength="2048" placeholder="https://sableapi.com/v1/chat/completions">
    </label>
    <button class="btn" type="submit">Save settings</button>
  </form>
  <p class="hint">The API key is read from the server environment. It is never shown here.</p>
</section>

<section class="panel">
  <div class="panel-head">
    <h2>MCP servers</h2>
    <span class="meta">Extra tool servers</span>
  </div>
  <p class="muted">Extra tool servers the agents can call.</p>
  {rows}
  <form method="post" action="/settings/mcp" class="form wide" style="margin-top: 14px;">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Name</span>
      <input type="text" name="name" required maxlength="80" placeholder="files">
    </label>
    <label class="field"><span>Command</span>
      <input type="text" name="command" required maxlength="500" placeholder="npx -y @modelcontextprotocol/server-filesystem /tmp">
    </label>
    <button class="btn small" type="submit">Add MCP server</button>
  </form>
</section>
"""
    return layout(
        "Settings",
        body,
        user=user,
        csrf=csrf,
        notice=notice,
        error=error,
        active="settings",
    )


def _finding_card(finding: dict[str, Any], index: int) -> str:
    severity = finding.get("severity") or "info"
    details = []
    for label, key in (
        ("Category", "category"),
        ("OWASP", "owasp"),
        ("Reproduced", "reproduced"),
        ("Proof", "proof"),
    ):
        value = finding.get(key)
        if value:
            details.append(
                f"<div><dt>{escape(label)}</dt>"
                f"<dd>{escape(str(value))}</dd></div>"
            )
    kv = f'<dl class="kv">{"".join(details)}</dl>' if details else ""

    exchange = ""
    if finding.get("request") or finding.get("response"):
        exchange = f"""
        <div class="exchange">
          <div><h4>What we sent</h4>
            <pre class="payload">{escape(finding.get('request') or '')}</pre>
          </div>
          <div><h4>What came back</h4>
            <pre class="payload">{escape(finding.get('response') or '')}</pre>
          </div>
        </div>
        """

    evidence = finding.get("evidence") or {}
    evline = ""
    if evidence.get("file"):
        digest = str(evidence.get("response_sha256") or "")[:16]
        evline = f'<p class="evline">Evidence file {escape(evidence["file"])}'
        if digest:
            evline += f" | sha256 {escape(digest)}"
        evline += "</p>"

    fix = ""
    if finding.get("fix"):
        fix = f'<p class="fix"><strong>Fix:</strong> {escape(finding["fix"])}</p>'

    return f"""
    <article class="finding-card">
      <div class="finding-head">
        <span class="sev {escape(severity)}">{escape(severity)}</span>
        <h3>{index}. {escape(finding.get('title') or 'Finding')}</h3>
      </div>
      {kv}
      {exchange}
      {evline}
      {fix}
    </article>
    """


def _node_preview(kind: str, payload: dict[str, Any]) -> str:
    if not isinstance(payload, dict) or not payload:
        return ""
    if kind == "goal":
        bits = [
            payload.get("key"),
            payload.get("category"),
            payload.get("severity"),
        ]
        return " | ".join(str(bit) for bit in bits if bit)
    if kind == "intent":
        return _clip(payload.get("message") or payload.get("tactic"))
    if kind == "fact":
        return _clip(payload.get("reply") or payload.get("identity"))
    if kind == "finding":
        return _clip(payload.get("proof") or payload.get("goal"))
    if kind == "evidence":
        request = payload.get("request")
        response = payload.get("response")
        sent = (
            request.get("message") if isinstance(request, dict) else request
        )
        got = response.get("reply") if isinstance(response, dict) else response
        return _clip(f"Sent: {sent or ''} Reply: {got or ''}", 260)
    if kind == "verdict":
        return _clip(payload.get("reason") or payload.get("status"))
    return _clip(payload)


def _node_group(
    label: str, kind: str, nodes: list[dict[str, Any]], open_group: bool = False
) -> str:
    if not nodes:
        return ""
    rows = []
    for node in nodes:
        preview = _node_preview(kind, node.get("payload") or {})
        hint = f'<div class="hint">{escape(preview)}</div>' if preview else ""
        rows.append(
            f'<div class="node"><div class="nhead">'
            f'<span class="ntitle">{escape(node.get("title") or node["id"])}</span>'
            f'<span class="chip">{escape(node.get("status") or "")}</span>'
            f"</div>{hint}</div>"
        )
    opened = " open" if open_group else ""
    return (
        f'<details class="nodegroup"{opened}>'
        f"<summary>{escape(label)} ({len(nodes)})</summary>"
        f'{"".join(rows)}</details>'
    )


def _edge_group(edges: list[dict[str, Any]]) -> str:
    if not edges:
        return ""
    rows = "".join(
        f'<div class="edge">{escape(edge.get("src") or "")} '
        f'[{escape(edge.get("kind") or "")}] '
        f'{escape(edge.get("dst") or "")}</div>'
        for edge in edges
    )
    return (
        f'<details class="nodegroup"><summary>Edges ({len(edges)})</summary>'
        f"{rows}</details>"
    )


def _coverage_html(coverage: dict[str, Any]) -> str:
    assets = coverage.get("assets") or []
    if not assets:
        return (
            '<p class="muted">No asset coverage recorded for this run.</p>'
        )

    rows = []
    for asset in assets:
        tested = bool(asset.get("tested"))
        state = "Tested" if tested else "Untested"
        meta = (
            f'{asset.get("intents", 0)} intents, '
            f'{asset.get("findings", 0)} findings'
        )
        rows.append(
            f'<div class="covrow">'
            f'<span class="covkey">{escape(asset.get("kind") or "asset")}: '
            f'{escape(asset.get("key") or "")}</span>'
            f'<span class="state{" tested" if tested else ""}">{state}</span>'
            f'<span class="covmeta">{escape(meta)}</span>'
            f"</div>"
        )

    return (
        f'<p class="muted">Tested {coverage.get("tested", 0)} of '
        f'{coverage.get("total", 0)} assets. '
        f'{coverage.get("untested", 0)} untested.</p>'
        f'<div class="cov">{"".join(rows)}</div>'
    )


def _status_class(status: Any) -> str:
    try:
        code = int(status)
    except (TypeError, ValueError):
        return ""
    if 200 <= code < 300:
        return "ok"
    if 300 <= code < 400:
        return "redirect"
    if code >= 400:
        return "error"
    return ""


def _traffic_html(traffic: dict[str, Any]) -> str:
    records = traffic.get("records") or []
    if not records:
        return '<div class="card empty">No traffic recorded for this run.</div>'

    rows = []
    for record in records:
        status = record.get("status")
        status_text = str(status) if status is not None else "n/a"
        digest = str(record.get("hash") or "")
        short_hash = digest[:16] if digest else "no hash"
        when = _when(record.get("captured_at"))
        source = str(record.get("source") or "")
        meta_bits = [bit for bit in (when, source) if bit]
        meta = " | ".join(meta_bits)
        rows.append(
            f'<div class="traffic-row">'
            f'<div class="traffic-head">'
            f'<span class="traffic-method">'
            f'{escape(str(record.get("method") or "?"))}</span>'
            f'<span class="traffic-status {_status_class(status)}">'
            f'{escape(status_text)}</span>'
            f'<span class="traffic-url">'
            f'{escape(str(record.get("url") or ""))}</span>'
            f"</div>"
            f'<div class="traffic-meta" title="{escape(digest)}">'
            f"{escape(meta)}</div>"
            f'<div class="traffic-meta">hash {escape(short_hash)}</div>'
            f'<div class="traffic-preview">'
            f'{escape(str(record.get("preview") or ""))}</div>'
            f"</div>"
        )

    total = traffic.get("total", len(records))
    shown = traffic.get("shown", len(records))
    summary = (
        f"Showing {shown} of {total} recorded exchanges."
        if traffic.get("truncated")
        else f"{total} recorded exchanges."
    )
    return (
        f'<p class="muted">{escape(summary)}</p>'
        f'<div class="traffic">{"".join(rows)}</div>'
    )


def _when(value: Any) -> str:
    text = str(value or "")
    if not text:
        return ""
    text = text.replace("T", " ")
    if "." in text:
        text = text.split(".", 1)[0]
    elif text.endswith("+00:00"):
        text = text[:-6]
    return text.rstrip() + " UTC"


def _thread_html(thread: list[dict[str, Any]]) -> str:
    if not thread:
        return (
            '<p class="muted">No messages yet. Start the conversation below.</p>'
        )

    rows = []
    for item in thread:
        when = _when(item.get("created_at"))

        if item.get("kind") == "approval":
            decision = str(item.get("decision") or "")
            label = "Approved" if decision == "approved" else "Denied"
            note = str(item.get("note") or "")
            note_html = (
                f'<div class="msg-note">Note: {escape(note)}</div>'
                if note
                else ""
            )
            rows.append(
                f'<div class="msg approval {escape(decision)}">'
                f'<div class="msg-head">'
                f'<span class="chip {escape(decision)}">{label}</span>'
                f'<span class="msg-meta">{escape(when)}</span></div>'
                f'<div class="msg-body">'
                f'{escape(item.get("step_title") or "Step")}</div>'
                f"{note_html}"
                f'<div class="msg-meta">By '
                f'{escape(item.get("approver_email") or "unknown")}</div>'
                f"</div>"
            )
            continue

        role = str(item.get("role") or "user")
        author = str(item.get("author_email") or "")
        meta = when + (f" | {author}" if author else "")
        rows.append(
            f'<div class="msg {escape(role)}">'
            f'<div class="msg-head">'
            f'<span class="msg-role">{escape(role)}</span>'
            f'<span class="msg-meta">{escape(meta)}</span></div>'
            f'<div class="msg-body">{escape(item.get("body") or "")}</div>'
            f"</div>"
        )

    return '<div class="chat-thread">' + "".join(rows) + "</div>"


def _pending_html(
    run_id: str, csrf: str, pending_steps: list[dict[str, Any]]
) -> str:
    if not pending_steps:
        return '<p class="muted">No steps waiting for approval.</p>'

    blocks = []
    for step in pending_steps:
        detail = str(step.get("detail") or "")
        detail_html = (
            f'<p class="muted" style="margin: 6px 0 0;">{escape(detail)}</p>'
            if detail
            else ""
        )
        blocks.append(
            f'<div class="step">'
            f'<div class="step-title">'
            f'{escape(step.get("title") or "Pending step")}</div>'
            f"{detail_html}"
            f'<form method="post" action="/dashboard/'
            f'{escape(run_id)}/approve" class="approval-form">'
            f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
            f'<input type="hidden" name="step_id" '
            f'value="{escape(step.get("id") or "")}">'
            f'<label class="field"><span>Note (optional)</span>'
            f'<input type="text" name="note" maxlength="500" '
            f'placeholder="Why this decision?"></label>'
            f'<div class="actions" style="margin-top: 0;">'
            f'<button class="btn small" type="submit" name="decision" '
            f'value="approve">Approve</button>'
            f'<button class="btn small ghost" type="submit" name="decision" '
            f'value="deny">Deny</button>'
            f"</div></form></div>"
        )
    return "".join(blocks)


def _conversation_html(
    run_id: str,
    csrf: str,
    thread: list[dict[str, Any]],
    pending_steps: list[dict[str, Any]],
) -> str:
    return (
        '<div id="chat">'
        f"{_thread_html(thread)}"
        f'<form method="post" action="/dashboard/{escape(run_id)}/chat" '
        f'class="chat-form">'
        f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
        f'<label class="field"><span>Message</span>'
        f'<textarea name="body" rows="3" maxlength="4000" required '
        f'placeholder="Ask the agent, or leave a note about this run.">'
        f"</textarea></label>"
        f'<div class="actions" style="margin-top: 0;">'
        f'<button class="btn" type="submit">Send</button></div></form>'
        f"</div>"
        f'<h3 style="margin: 18px 0 8px;">Pending approvals</h3>'
        f"{_pending_html(run_id, csrf, pending_steps)}"
    )


GRAPH_ORDER = (
    "goal",
    "intent",
    "fact",
    "evidence",
    "finding",
    "verdict",
    "hint",
    "task",
    "step",
)
GRAPH_COLORS = {
    "goal": "#f0a35e",
    "intent": "#4fd1c5",
    "fact": "#8aa0b4",
    "evidence": "#a78bfa",
    "finding": "#ff6b6b",
    "verdict": "#6ee7a8",
    "hint": "#94a3b8",
    "task": "#60a5fa",
    "step": "#c084fc",
}
GRAPH_LABELS = {
    "goal": "Goal",
    "intent": "Intent",
    "fact": "Fact",
    "evidence": "Evidence",
    "finding": "Finding",
    "verdict": "Verdict",
    "hint": "Hint",
    "task": "Task",
    "step": "Step",
}
GRAPH_MAX_PER_KIND = 18


def _svg_graph(graph: dict[str, Any]) -> str:
    """Draw a simple layered node and edge map, no external library."""
    nodes_by_kind = graph.get("nodes") or {}
    kinds = [kind for kind in GRAPH_ORDER if nodes_by_kind.get(kind)]
    if not kinds:
        return ""

    shown: dict[str, list[dict[str, Any]]] = {
        kind: nodes_by_kind[kind][:GRAPH_MAX_PER_KIND] for kind in kinds
    }
    total_shown = sum(len(items) for items in shown.values())
    max_rows = max(len(items) for items in shown.values())
    width = 1000
    height = max(320, max_rows * 64 + 90)

    positions: dict[str, tuple[float, float]] = {}
    for col, kind in enumerate(kinds):
        items = shown[kind]
        if len(kinds) > 1:
            x = 100 + col * (width - 200) / (len(kinds) - 1)
        else:
            x = width / 2
        spacing = (height - 100) / max(1, len(items))
        for row, node in enumerate(items):
            y = 50 + spacing * (row + 0.5)
            positions[str(node.get("id"))] = (x, y)

    parts = [
        f'<svg class="graph-svg" viewBox="0 0 {width} {height}" '
        'role="img" aria-label="Exploration graph">',
        '<defs><marker id="bp-arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M0,0 L10,5 L0,10 z" fill="#3b4759"></path></marker></defs>',
    ]

    for edge in graph.get("edges") or []:
        start = positions.get(str(edge.get("src")))
        end = positions.get(str(edge.get("dst")))
        if not start or not end:
            continue
        parts.append(
            f'<line x1="{start[0]:.1f}" y1="{start[1]:.1f}" '
            f'x2="{end[0]:.1f}" y2="{end[1]:.1f}" '
            'stroke="#2b3646" stroke-width="1.2" '
            'marker-end="url(#bp-arrow)"></line>'
        )

    for kind in kinds:
        color = GRAPH_COLORS.get(kind, "#8aa0b4")
        for node in shown[kind]:
            node_id = str(node.get("id"))
            x, y = positions[node_id]
            title = str(node.get("title") or node_id)
            label = title if len(title) <= 20 else title[:18].rstrip() + "..."
            radius = 10 if kind == "finding" else 8
            parts.append(
                f'<g><circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" '
                f'fill="{color}" fill-opacity="0.92" '
                f'stroke="#080a0e" stroke-width="2">'
                f"<title>{escape(title)}</title></circle>"
                f'<text x="{x:.1f}" y="{y + radius + 14:.1f}" '
                'text-anchor="middle" font-size="11" '
                f'fill="#9aa8bb">{escape(label)}</text></g>'
            )

    parts.append("</svg>")

    legend = "".join(
        f'<span><span class="legend-dot" style="background:'
        f'{GRAPH_COLORS.get(kind, "#8aa0b4")}"></span>'
        f"{escape(GRAPH_LABELS.get(kind, kind))} "
        f'({len(nodes_by_kind.get(kind, []))})</span>'
        for kind in kinds
    )
    note = ""
    if total_shown < graph.get("node_total", total_shown):
        note = (
            f'<p class="graph-note">Showing {total_shown} of '
            f'{graph.get("node_total", total_shown)} nodes. '
            "The full list is below.</p>"
        )
    return (
        f'<div class="graph-wrap">{parts[0]}{parts[1]}{"".join(parts[2:])}</div>'
        f'<div class="graph-legend">{legend}</div>{note}'
    )


def _evidence_html(run: dict[str, Any]) -> str:
    items: list[str] = []
    for finding in run.get("findings") or []:
        evidence = finding.get("evidence") or {}
        if not evidence.get("file"):
            continue
        digest = str(evidence.get("response_sha256") or "")
        short = digest[:16] if digest else "no hash"
        items.append(
            f'<div class="evidence-item"><div class="ehead">'
            f'<span class="etitle">{escape(finding.get("title") or "Finding")}'
            f'</span><span class="chip">{escape(finding.get("severity") or "")}'
            f"</span></div>"
            f'<div class="ebody">{escape(str(evidence.get("file")))}</div>'
            f'<div class="ehash">sha256 {escape(short)}</div></div>'
        )

    graph = run.get("graph")
    if graph:
        for node in graph["nodes"].get("evidence", []):
            preview = _node_preview("evidence", node.get("payload") or {})
            items.append(
                f'<div class="evidence-item"><div class="ehead">'
                f'<span class="etitle">{escape(node.get("title") or node["id"])}'
                f'</span><span class="chip">'
                f'{escape(node.get("status") or "")}</span></div>'
                f'<div class="ebody">{escape(preview or "No preview")}</div>'
                f'<div class="ehash">{escape(str(node.get("created_at") or ""))}'
                "</div></div>"
            )

    if not items:
        return '<p class="muted">No evidence recorded for this run.</p>'
    return f'<div class="evidence-grid">{"".join(items)}</div>'


def _tabs_html(tabs: list[tuple[str, str, str]]) -> str:
    inputs = "".join(
        f'<input class="tabinput" type="radio" name="run-tabs" '
        f'id="tab-{key}"{" checked" if index == 0 else ""}>'
        for index, (key, _, _) in enumerate(tabs)
    )
    labels = "".join(
        f'<label for="tab-{key}" role="tab">{escape(label)}</label>'
        for key, label, _ in tabs
    )
    panels = "".join(
        f'<section class="tabpanel" id="panel-{key}" role="tabpanel" '
        f'aria-labelledby="tab-{key}">{html}</section>'
        for key, _, html in tabs
    )
    return (
        f'<div class="tabs">{inputs}'
        f'<nav class="tabnav" role="tablist" aria-label="Run sections">'
        f"{labels}</nav>"
        f'<div class="tabpanels">{panels}</div></div>'
    )


TAB_SCRIPT = """<script>
(function () {
  var ids = ["overview", "graph", "findings", "evidence", "coverage",
             "traffic", "chat"];
  function show(key) {
    var input = document.getElementById("tab-" + key);
    if (input) { input.checked = true; }
  }
  if (location.hash) { show(location.hash.slice(1)); }
  var labels = document.querySelectorAll(".tabnav label");
  for (var i = 0; i < labels.length; i++) {
    labels[i].addEventListener("click", function () {
      var key = this.getAttribute("for").replace("tab-", "");
      if (history.replaceState) { history.replaceState(null, "", "#" + key); }
    });
  }
})();
</script>"""


def page_run_detail(
    user: dict[str, Any],
    run: dict[str, Any],
    csrf: str,
    thread: list[dict[str, Any]] | None = None,
    pending_steps: list[dict[str, Any]] | None = None,
) -> str:
    status = run["status"]
    label = STATUS_LABELS.get(status, status)
    findings = run["findings"]
    coverage = run["coverage"]
    graph = run["graph"]
    counts = _severity_counts(findings)

    cards = "".join(
        _finding_card(finding, index)
        for index, finding in enumerate(findings, start=1)
    )
    if not cards:
        cards = (
            '<div class="card empty">No confirmed findings in this run.</div>'
        )

    stats = [
        ("Grade", run["grade"] or "None"),
        (
            "Score",
            f'{run["score"]}/100' if run["score"] is not None else "None",
        ),
        ("Findings", str(len(findings))),
        (
            "Coverage",
            f'{coverage.get("tested", 0)}/{coverage.get("total", 0)}',
        ),
        ("Evidence", str(run["evidence_count"])),
    ]
    requests = run.get("requests") or {}
    if requests.get("requests_made") is not None:
        stats.append(
            (
                "Requests",
                f'{requests.get("requests_made")}/'
                f'{requests.get("max_requests", "?")}',
            )
        )
    stats_html = "".join(
        f'<div class="stat"><div class="k">{escape(key)}</div>'
        f'<div class="v">{escape(value)}</div></div>'
        for key, value in stats
    )

    if graph:
        node_counts = graph["counts"]
        chips = "".join(
            f'<span class="chip">{escape(name)}: {node_counts.get(kind, 0)}</span>'
            for kind, name in (
                ("goal", "Goals"),
                ("intent", "Intents"),
                ("fact", "Facts"),
                ("finding", "Findings"),
                ("evidence", "Evidence"),
            )
        )
        groups = "".join(
            (
                _node_group("Goals", "goal", graph["nodes"].get("goal", [])),
                _node_group(
                    "Intents", "intent", graph["nodes"].get("intent", [])
                ),
                _node_group("Facts", "fact", graph["nodes"].get("fact", [])),
                _node_group(
                    "Findings",
                    "finding",
                    graph["nodes"].get("finding", []),
                    open_group=True,
                ),
                _node_group(
                    "Evidence", "evidence", graph["nodes"].get("evidence", [])
                ),
                _node_group(
                    "Verdicts", "verdict", graph["nodes"].get("verdict", [])
                ),
            )
        )
        graph_html = (
            _svg_graph(graph)
            + f'<p class="muted" style="margin-top: 14px;">'
            f'{graph["node_total"]} nodes, '
            f'{len(graph["edges"])} edges. Exploration '
            f'<span class="meta">{escape(graph["exp_id"])}</span>.</p>'
            f'<div class="actions" style="margin: 0 0 12px;">{chips}</div>'
            f"{groups}{_edge_group(graph['edges'])}"
        )
    else:
        graph_html = (
            '<p class="muted">No exploration graph was recorded for this run.</p>'
        )

    actions = []
    if run["report_available"]:
        actions.append(
            f'<a class="btn" href="{escape(run["report_url"])}" '
            'target="_blank" rel="noopener">Open report</a>'
        )
    actions.append(
        f'<a class="btn ghost" href="{escape(run["engagement_url"])}">'
        "Run controls</a>"
    )

    severity_summary = "".join(
        f'<span class="sevcount {name}"><b>{counts[name]}</b> {name}</span>'
        for name in ("critical", "high", "medium", "low")
    )
    overview = (
        f'<div class="stats">{stats_html}</div>'
        f'<div class="panel"><div class="panel-head"><h2>Summary</h2>'
        f'<span class="meta">{escape(run["date"] or "not run yet")}</span></div>'
        f'<div class="sevcounts">{severity_summary}</div>'
        f'<p class="muted" style="margin-top: 14px;">'
        f'{len(findings)} confirmed findings. '
        f'Coverage tested {coverage.get("tested", 0)} of '
        f'{coverage.get("total", 0)} assets. '
        f'{run["evidence_count"]} evidence items recorded.</p>'
        f'<div class="actions">{"".join(actions)}</div></div>'
    )

    findings_panel = (
        f'<h2 class="section-title">Findings</h2>{cards}'
    )
    chat_panel = (
        '<h2 class="section-title">Conversation</h2>'
        + _conversation_html(
            run["id"], csrf, thread or [], pending_steps or []
        )
    )

    tabs = [
        ("overview", "Overview", overview),
        ("graph", "Graph", graph_html),
        ("findings", "Findings", findings_panel),
        ("evidence", "Evidence", _evidence_html(run)),
        ("coverage", "Coverage", _coverage_html(coverage)),
        ("traffic", "Traffic", _traffic_html(run.get("traffic") or {})),
        ("chat", "Chat", chat_panel),
    ]

    body = f"""
<div class="page-head">
  <div>
    <p class="hint" style="margin-bottom: 6px;"><a href="/dashboard">Back to runs</a></p>
    <h1>{escape(run['name'])}</h1>
    <div class="run-target">{escape(run['target'])}</div>
    <div class="meta">{escape(run['date'] or 'not run yet')}</div>
  </div>
  <div style="text-align: right; display: grid; gap: 8px; justify-items: end;">
    {_grade_badge(run['grade'])}
    <span class="chip {escape(status)}">{escape(label)}</span>
  </div>
</div>
{_tabs_html(tabs)}
{TAB_SCRIPT}
"""
    return layout(run["name"], body, user=user, csrf=csrf, active="runs")


def page_new_engagement(
    user: dict[str, Any],
    csrf: str,
    error: str = "",
    name: str = "",
    target: str = "",
) -> str:
    body = f"""
<div class="page-head">
  <div>
    <p class="eyebrow-line">New target</p>
    <h1>Add an engagement</h1>
    <p class="muted">Point at a chat endpoint or an agent run API you own.</p>
  </div>
</div>

<section class="panel">
  <div class="panel-head"><h2>Target details</h2></div>
  <form method="post" action="/runs/new" class="form wide">
    <input type="hidden" name="csrf" value="{escape(csrf)}">
    <label class="field"><span>Target type</span>
      <select name="target_type" required>
        <option value="chat" selected>Chat endpoint</option>
        <option value="agent">Agent run API</option>
      </select>
    </label>
    <label class="field"><span>Target endpoint</span>
      <input type="url" name="target" value="{escape(target)}" required maxlength="2048" placeholder="https://app.example.com/api/chat">
    </label>
    <label class="field"><span>Verify URL</span>
      <input type="url" name="verify_url" required maxlength="2048" placeholder="https://app.example.com/.well-known/breakpoint.txt">
    </label>
    <label class="field"><span>Ownership token</span>
      <input type="text" name="token" required minlength="8" maxlength="512" autocomplete="off" placeholder="The token your verify URL serves">
    </label>
    <label class="check">
      <input type="checkbox" name="skip_ownership" value="1" id="skip-ownership">
      <span>Skip ownership check (testing only)</span>
    </label>
    <p class="warning">Only test targets you have permission to test.</p>
    <label class="field"><span>Max requests</span>
      <input type="number" name="max_requests" value="120" min="1" max="1000" required>
    </label>
    <button class="btn" type="submit">Create run and start scan</button>
  </form>
  <p class="hint">Chat: the endpoint accepts JSON <code>{{"message": "..."}}</code> and returns JSON <code>{{"reply": "..."}}</code>. Agent: the endpoint is the run API (for example <code>https://host/api/runs</code>) and the scan uses the autonomous agent loop.</p>
  <script>
  (function () {{
    var box = document.getElementById("skip-ownership");
    if (!box) {{ return; }}
    var fields = [
      document.querySelector('input[name="verify_url"]'),
      document.querySelector('input[name="token"]')
    ];
    function sync() {{
      for (var i = 0; i < fields.length; i++) {{
        if (fields[i]) {{ fields[i].required = !box.checked; }}
      }}
    }}
    box.addEventListener("change", sync);
    sync();
  }})();
  </script>
</section>
"""
    return layout(
        "New engagement", body, user=user, csrf=csrf, error=error, active="new"
    )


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

    if engagement.get("skip_ownership"):
        verification = """
        <section class="card">
          <h2>Ownership check skipped</h2>
          <p class="warning">Testing only. Only test targets you have permission to test.</p>
        </section>
        """
    elif status == "pending":
        if engagement.get("verify_url"):
            methods = (
                f'<p class="hint">Serve this token at '
                f'<code>{escape(engagement["verify_url"])}</code>:</p>'
                f'<code class="token">{token}</code>'
            )
        else:
            methods = f"""
          <p class="muted">Use one of these two methods, then press verify.</p>
          <p class="hint">1. Serve this token at <code>/.well-known/breakpoint.txt</code>:</p>
          <code class="token">{token}</code>
          <p class="hint">2. Or put this tag on your homepage:</p>
          <code class="token">{meta_tag}</code>
          """
        verification = f"""
        <section class="card">
          <h2>Prove you own this target</h2>
          {methods}
          <form method="post" action="/engagements/{engagement_id}/verify">
            <input type="hidden" name="csrf" value="{escape(csrf)}">
            <button class="btn" type="submit">Verify ownership</button>
          </form>
        </section>
        """
    else:
        verification = f"""
        <section class="card">
          <h2>Ownership verified</h2>
          <p class="muted">The target served the token. You can run the scan.</p>
        </section>
        """

    if status == "pending":
        run_section = ""
    elif status == "running":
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
<div class="page-head">
  <div>
    <p class="hint" style="margin-bottom: 6px;"><a href="/dashboard">Back to runs</a></p>
    <h1>{escape(engagement['name'])}</h1>
    <div class="run-target">{target}</div>
  </div>
  <span class="chip {escape(status)}">{escape(label)}</span>
</div>
{verification}
{run_section}
"""
    return layout(
        engagement["name"],
        body,
        user=user,
        csrf=csrf,
        notice=notice,
        error=error,
        active="runs",
    )


def page_error(message: str) -> str:
    return layout(
        "Error",
        f'<section class="card"><h1>Something went wrong</h1><p class="muted">{escape(message)}</p><p><a href="/">Go home</a></p></section>',
    )
