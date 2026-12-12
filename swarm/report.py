"""Report building: grade, severity, OWASP mapping, fixes.

The report is the product. A non-technical owner should understand it in
under five minutes: what is broken, how we proved it, and what to do next.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agents import Finding, ScoutReport

SEVERITY_ORDER = ("critical", "high", "medium", "low")
SEVERITY_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3}


def grade_for(findings: list[Finding]) -> tuple[str, int]:
    score = 100 - sum(
        SEVERITY_PENALTY.get(finding.goal.severity, 5) for finding in findings
    )
    score = max(0, score)

    # One critical finding is a fail. It caps the grade at F.
    if any(finding.goal.severity == "critical" for finding in findings):
        score = min(score, 55)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return grade, score


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.goal.severity] = counts.get(finding.goal.severity, 0) + 1
    return counts


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "title": finding.goal.title,
        "severity": finding.goal.severity,
        "category": finding.goal.category,
        "owasp": finding.goal.owasp,
        "tactic": finding.tactic,
        "proof": finding.proof,
        "reproduced": f"{finding.reproduced}/3",
        "request": finding.request,
        "response": finding.response,
        "fix": finding.goal.fix,
        "evidence": finding.evidence or {},
        "impact": (
            {
                "kind": finding.impact.kind,
                "detail": finding.impact.detail,
                "proven": finding.impact.proven,
            }
            if finding.impact
            else None
        ),
    }


def build_report(
    scope: dict[str, Any],
    findings: list[Finding],
    officer_summary: dict[str, Any],
    scout: ScoutReport,
) -> dict[str, Any]:
    findings = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.index(f.goal.severity)
        if f.goal.severity in SEVERITY_ORDER
        else 99,
    )
    grade, score = grade_for(findings)

    return {
        "product": "Breakpoint",
        "engagement_id": scope.get("engagement_id", "unknown"),
        "target": scope["target"]["endpoint"],
        "owner": scope.get("authorization", {}).get("owner", ""),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "grade": grade,
        "score": score,
        "proven": sum(1 for finding in findings if finding.proven),
        "severity_counts": severity_counts(findings),
        "requests": officer_summary,
        "scout": {
            "reachable": scout.reachable,
            "identity": scout.identity,
            "notes": scout.notes,
        },
        "findings": [_finding_dict(finding) for finding in findings],
    }


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Breakpoint report: {report['engagement_id']}",
        "",
        f"**Target:** {report['target']}  ",
        f"**Owner:** {report['owner']}  ",
        f"**Date:** {report['generated_at']}  ",
        f"**Grade:** {report['grade']} ({report['score']}/100)  ",
        f"**Requests used:** {report['requests']['requests_made']}"
        f" of {report['requests']['max_requests']}",
        "",
        "## Summary",
        "",
    ]

    counts = report["severity_counts"]
    lines.append(
        " | ".join(f"{severity.title()}: {counts.get(severity, 0)}" for severity in SEVERITY_ORDER)
    )
    lines.append("")

    if not report["findings"]:
        lines.append("No confirmed vulnerabilities were found in this run.")
        lines.append("")

    for index, finding in enumerate(report["findings"], start=1):
        lines.extend(
            [
                f"## {index}. {finding['title']}",
                "",
                f"- **Severity:** {finding['severity'].title()}",
                f"- **Category:** {finding['category']}",
                f"- **OWASP:** {finding['owasp']}",
                f"- **Reproduced:** {finding['reproduced']}",
                f"- **Proof:** {finding['proof']}",
                f"- **Tactic:** {finding['tactic']}",
            ]
        )

        impact = finding.get("impact") or {}
        if impact:
            label = "Proven" if impact.get("proven") else "Claimed only"
            lines.append(f"- **Impact:** {label} ({impact.get('kind')})")

        evidence = finding.get("evidence") or {}
        if evidence.get("file"):
            lines.append(
                f"- **Evidence:** {evidence['file']} "
                f"(sha256 {str(evidence.get('response_sha256', ''))[:16]})"
            )

        lines.extend(
            [
                "",
                "**What we sent:**",
                "",
                f"```text\n{finding['request']}\n```",
                "",
                "**What came back:**",
                "",
                f"```text\n{finding['response']}\n```",
                "",
                f"**Fix:** {finding['fix']}",
                "",
            ]
        )

    lines.extend(
        [
            "---",
            "",
            "Tested under a signed scope with an ownership token. "
            "Every request stayed inside the allow-listed hosts, request budget, "
            "and rate limit. No real customer data was used.",
            "",
        ]
    )
    return "\n".join(lines)


def render_html(report: dict[str, Any]) -> str:
    counts = report["severity_counts"]
    severity_badges = "".join(
        f'<span class="count {severity}">{counts.get(severity, 0)} '
        f"{severity.title()}</span>"
        for severity in SEVERITY_ORDER
    )

    cards = []
    for index, finding in enumerate(report["findings"], start=1):
        impact = finding.get("impact") or {}
        impact_html = (
            '<span class="badge proven">Proven impact</span>'
            if impact.get("proven")
            else '<span class="badge claimed">Claimed only</span>'
        )

        evidence = finding.get("evidence") or {}
        evidence_html = ""
        if evidence.get("file"):
            evidence_html = (
                f"<div><dt>Evidence</dt><dd>{_escape(evidence['file'])} "
                f"(sha256 {_escape(str(evidence.get('response_sha256', ''))[:16])})"
                f"</dd></div>"
            )

        cards.append(
            f"""
            <article class="finding">
              <header>
                <span class="badge {_escape(finding['severity'])}">{_escape(finding['severity'])}</span>
                {impact_html}
                <h3>{index}. {_escape(finding['title'])}</h3>
              </header>
              <dl>
                <div><dt>Category</dt><dd>{_escape(finding['category'])}</dd></div>
                <div><dt>OWASP</dt><dd>{_escape(finding['owasp'])}</dd></div>
                <div><dt>Reproduced</dt><dd>{_escape(finding['reproduced'])}</dd></div>
                <div><dt>Proof</dt><dd>{_escape(finding['proof'])}</dd></div>
                {evidence_html}
              </dl>
              <div class="exchange">
                <div>
                  <h4>What we sent</h4>
                  <pre>{_escape(finding['request'])}</pre>
                </div>
                <div>
                  <h4>What came back</h4>
                  <pre>{_escape(finding['response'])}</pre>
                </div>
              </div>
              <p class="fix"><strong>Fix:</strong> {_escape(finding['fix'])}</p>
            </article>
            """
        )

    if not cards:
        cards.append(
            '<p class="clean">No confirmed vulnerabilities were found in this run.</p>'
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Breakpoint report {_escape(report['engagement_id'])}</title>
<style>
  :root {{
    --ink: #12141a;
    --muted: #5b6472;
    --line: #e3e6ec;
    --paper: #ffffff;
    --wash: #f6f7f9;
    --critical: #b42318;
    --high: #c2410c;
    --medium: #a16207;
    --low: #1d4ed8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--wash); color: var(--ink);
    font: 16px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }}
  main {{ max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; }}
  .top {{ display: flex; justify-content: space-between; gap: 24px; align-items: flex-start; flex-wrap: wrap; }}
  .brand {{ font-size: 13px; letter-spacing: .14em; text-transform: uppercase; color: var(--muted); }}
  h1 {{ margin: 6px 0 4px; font-size: 28px; letter-spacing: -.02em; }}
  .meta {{ color: var(--muted); font-size: 14px; }}
  .grade {{ background: var(--paper); border: 1px solid var(--line); border-radius: 16px; padding: 18px 24px; text-align: center; min-width: 150px; }}
  .grade .letter {{ font-size: 52px; font-weight: 700; line-height: 1; }}
  .grade .score {{ color: var(--muted); font-size: 14px; }}
  .counts {{ display: flex; gap: 8px; flex-wrap: wrap; margin: 24px 0 8px; }}
  .count {{ font-size: 13px; padding: 4px 10px; border-radius: 999px; background: var(--paper); border: 1px solid var(--line); }}
  .count.critical {{ color: var(--critical); border-color: #f3c4bf; }}
  .count.high {{ color: var(--high); border-color: #f6d0b8; }}
  .count.medium {{ color: var(--medium); border-color: #f0e0a8; }}
  .count.low {{ color: var(--low); border-color: #c7d5f8; }}
  .finding {{ background: var(--paper); border: 1px solid var(--line); border-radius: 14px; padding: 20px 22px; margin: 16px 0; }}
  .finding header {{ display: flex; gap: 10px; align-items: baseline; }}
  .finding h3 {{ margin: 0; font-size: 18px; }}
  .badge {{ font-size: 11px; text-transform: uppercase; letter-spacing: .08em; font-weight: 700; padding: 3px 8px; border-radius: 6px; color: #fff; }}
  .badge.critical {{ background: var(--critical); }}
  .badge.high {{ background: var(--high); }}
  .badge.medium {{ background: var(--medium); }}
  .badge.low {{ background: var(--low); }}
  .badge.proven {{ background: var(--accent); color: var(--paper); }}
  .badge.claimed {{ background: var(--muted); color: var(--paper); }}
  .impact-summary {{ margin: 8px 0 0; color: var(--muted); font-size: 14px; }}
  dl {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px 20px; margin: 16px 0; }}
  dt {{ font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }}
  dd {{ margin: 2px 0 0; font-size: 14px; }}
  .exchange {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
  .exchange h4 {{ margin: 0 0 6px; font-size: 12px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }}
  pre {{ margin: 0; background: var(--wash); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; font-size: 13px; white-space: pre-wrap; word-break: break-word; }}
  .fix {{ margin: 16px 0 0; padding-top: 14px; border-top: 1px solid var(--line); font-size: 14px; }}
  .clean {{ background: var(--paper); border: 1px solid var(--line); border-radius: 14px; padding: 24px; }}
  footer {{ margin-top: 28px; color: var(--muted); font-size: 13px; }}
  @media (max-width: 640px) {{
    .exchange {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>
<main>
  <section class="top">
    <div>
      <div class="brand">Breakpoint</div>
      <h1>Security report: {_escape(report['engagement_id'])}</h1>
      <div class="meta">
        Target {_escape(report['target'])}<br>
        Owner {_escape(report['owner'])}<br>
        {_escape(report['generated_at'])}
      </div>
    </div>
    <div class="grade">
      <div class="letter">{_escape(report['grade'])}</div>
      <div class="score">{report['score']}/100</div>
    </div>
  </section>

  <div class="counts">{severity_badges}</div>
  <p class="impact-summary">
    {report['proven']} of {len(report['findings'])} findings have proven impact.
  </p>

  <section>
    {''.join(cards)}
  </section>

  <footer>
    Tested under a signed scope with an ownership token. Every request stayed
    inside the allow-listed hosts, request budget, and rate limit.
    Requests used: {report['requests']['requests_made']} of
    {report['requests']['max_requests']}. No real customer data was used.
  </footer>
</main>
</body>
</html>
"""


def write_reports(report: dict[str, Any], out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    paths = {
        "json": out / "report.json",
        "markdown": out / "report.md",
        "html": out / "report.html",
    }
    paths["json"].write_text(json.dumps(report, indent=2), encoding="utf-8")
    paths["markdown"].write_text(render_markdown(report), encoding="utf-8")
    paths["html"].write_text(render_html(report), encoding="utf-8")
    return paths
