"""Read-only loaders for the dashboard.

A run is one engagement's latest scan. The summary comes from
`report.json` when it exists, with `graph.db` as the fallback so the
dashboard still works for runs that only wrote a graph. Nothing here
writes to the web DB or the graph DB.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

SEVERITY_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3}
SEVERITY_ORDER = ("critical", "high", "medium", "low")
GRAPH_KINDS = (
    "goal",
    "intent",
    "fact",
    "finding",
    "evidence",
    "verdict",
    "hint",
    "task",
    "step",
)


def run_dir(engagement: dict[str, Any], data_dir: str | Path) -> Path:
    """Where this engagement's report, graph and evidence live."""
    report_dir = engagement.get("report_dir")
    if report_dir:
        return Path(report_dir)
    return Path(data_dir) / "reports" / str(engagement["id"])


def pretty_date(value: Any) -> str:
    if not value:
        return ""
    text = str(value).replace("T", " ")
    return text.replace("+00:00", " UTC")


def grade_from_findings(findings: list[dict[str, Any]]) -> tuple[str, int]:
    severities = [
        str(finding.get("severity", "")).lower() for finding in findings
    ]
    score = 100 - sum(SEVERITY_PENALTY.get(item, 5) for item in severities)
    score = max(0, score)
    if "critical" in severities:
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


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_json_any(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read a JSONL file, skipping blank lines and broken records."""
    records: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    records.append(item)
    except OSError:
        return []
    return records


def _open_readonly(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5
    )
    conn.row_factory = sqlite3.Row
    return conn


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }


def _payload(raw: Any) -> dict[str, Any]:
    try:
        data = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _choose_exploration(
    rows: list[dict[str, Any]],
    engagement: dict[str, Any],
    require_match: bool,
) -> dict[str, Any] | None:
    """Pick the exploration that belongs to this engagement.

    Rows arrive newest first. The web app names explorations with the
    engagement id as a prefix, so that is the strongest match. Target
    equality is the fallback.
    """
    engagement_id = str(engagement.get("id") or "")
    target = str(engagement.get("target_url") or "")

    if engagement_id:
        for row in rows:
            if str(row.get("id", "")).startswith(engagement_id):
                return row
    if target:
        for row in rows:
            if str(row.get("target", "")) == target:
                return row
    if require_match:
        return None
    return rows[0] if rows else None


def _coverage(
    conn: sqlite3.Connection, tables: set[str], exp_id: str
) -> list[dict[str, Any]] | None:
    if "assets" not in tables:
        return None

    assets = [
        dict(row)
        for row in conn.execute(
            """
            SELECT id, kind, key FROM assets
            WHERE exp_id = ? ORDER BY kind, key
            """,
            (exp_id,),
        )
    ]
    if not assets:
        return []

    if "anchors" in tables and "nodes" in tables:
        try:
            rows = conn.execute(
                """
                SELECT a.id, a.kind, a.key,
                       SUM(CASE WHEN n.kind = 'intent' THEN 1 ELSE 0 END)
                           AS intents,
                       SUM(CASE WHEN n.kind = 'finding' THEN 1 ELSE 0 END)
                           AS findings
                FROM assets a
                LEFT JOIN anchors an ON an.asset_id = a.id
                    AND an.relation IN ('tested', 'reaches')
                LEFT JOIN nodes n ON n.id = an.node_id
                WHERE a.exp_id = ?
                GROUP BY a.id, a.kind, a.key
                ORDER BY a.kind, a.key
                """,
                (exp_id,),
            ).fetchall()
        except sqlite3.Error:
            rows = []

        if rows:
            return [
                {
                    "asset_id": row["id"],
                    "kind": row["kind"],
                    "key": row["key"],
                    "tested": int(row["intents"] or 0) > 0,
                    "intents": int(row["intents"] or 0),
                    "findings": int(row["findings"] or 0),
                }
                for row in rows
            ]

    return [
        {
            "asset_id": asset["id"],
            "kind": asset["kind"],
            "key": asset["key"],
            "tested": False,
            "intents": 0,
            "findings": 0,
        }
        for asset in assets
    ]


def load_graph(
    graph_path: str | Path,
    engagement: dict[str, Any],
    require_match: bool = False,
) -> dict[str, Any] | None:
    """Load one exploration from a graph DB without writing to it."""
    path = Path(graph_path)
    if not path.is_file():
        return None

    try:
        conn = _open_readonly(path)
    except sqlite3.Error:
        return None

    try:
        tables = _tables(conn)
        if "explorations" not in tables or "nodes" not in tables:
            return None

        rows = [
            {
                "id": row["id"],
                "target": row["target"],
                "created_at": row["created_at"],
            }
            for row in conn.execute(
                "SELECT id, target, created_at FROM explorations "
                "ORDER BY created_at DESC"
            )
        ]
        exp = _choose_exploration(rows, engagement, require_match)
        if exp is None:
            return None
        exp_id = exp["id"]

        nodes = [
            {
                "id": row["id"],
                "kind": row["kind"],
                "status": row["status"],
                "title": row["title"],
                "payload": _payload(row["payload"]),
                "created_at": row["created_at"],
            }
            for row in conn.execute(
                """
                SELECT id, kind, status, title, payload, created_at
                FROM nodes WHERE exp_id = ?
                ORDER BY created_at, id
                """,
                (exp_id,),
            )
        ]

        by_kind: dict[str, list[dict[str, Any]]] = {
            kind: [] for kind in GRAPH_KINDS
        }
        for node in nodes:
            by_kind.setdefault(node["kind"], []).append(node)

        edges = [
            dict(row)
            for row in conn.execute(
                "SELECT src, dst, kind FROM edges WHERE exp_id = ? ORDER BY id",
                (exp_id,),
            )
        ]

        coverage = _coverage(conn, tables, exp_id)

        return {
            "exp_id": exp_id,
            "target": exp["target"],
            "created_at": exp["created_at"],
            "nodes": by_kind,
            "counts": {
                kind: len(items) for kind, items in by_kind.items()
            },
            "node_total": len(nodes),
            "edges": edges,
            "coverage": coverage,
        }
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    evidence = finding.get("evidence")
    return {
        "title": str(finding.get("title") or finding.get("goal") or "Finding"),
        "severity": str(finding.get("severity") or "").lower(),
        "category": str(finding.get("category") or ""),
        "owasp": str(finding.get("owasp") or ""),
        "proof": str(finding.get("proof") or ""),
        "reproduced": str(finding.get("reproduced") or ""),
        "request": str(finding.get("request") or ""),
        "response": str(finding.get("response") or ""),
        "fix": str(finding.get("fix") or ""),
        "evidence": evidence if isinstance(evidence, dict) else {},
    }


def _coverage_summary(
    rows: list[dict[str, Any]] | None, source: str
) -> dict[str, Any]:
    assets = [
        {
            "asset_id": row.get("asset_id") or row.get("id") or "",
            "kind": str(row.get("kind") or ""),
            "key": str(row.get("key") or ""),
            "tested": bool(row.get("tested")),
            "intents": int(row.get("intents", 0) or 0),
            "findings": int(row.get("findings", 0) or 0),
        }
        for row in (rows or [])
    ]
    tested = sum(1 for asset in assets if asset["tested"])
    return {
        "assets": assets,
        "total": len(assets),
        "tested": tested,
        "untested": len(assets) - tested,
        "source": source,
    }


TRAFFIC_FILES = (
    "proxy.jsonl",
    "browser_capture.jsonl",
    "capture.jsonl",
    "recording.jsonl",
    "traffic.jsonl",
)
TRAFFIC_LIMIT = 200
TRAFFIC_PREVIEW = 180


def _preview(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            value = str(value)
    text = " ".join(value.split())
    if len(text) > TRAFFIC_PREVIEW:
        text = text[: TRAFFIC_PREVIEW - 3].rstrip() + "..."
    return text


def _traffic_record(
    record: dict[str, Any], source: str
) -> dict[str, Any] | None:
    """Normalise a proxy, capture, or evidence record for the view."""
    replay = record.get("replay")
    replay = replay if isinstance(replay, dict) else {}

    method = str(record.get("method") or replay.get("method") or "")
    url = str(record.get("url") or replay.get("url") or "")
    if not url:
        return None

    status = record.get("status")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None

    response = record.get("response")
    request = record.get("request")
    preview = _preview(response) or _preview(request)

    digest = (
        record.get("response_sha256")
        or record.get("record_sha256")
        or record.get("request_sha256")
        or ""
    )

    return {
        "method": method.upper() or "?",
        "url": url,
        "status": status,
        "captured_at": str(
            record.get("captured_at")
            or record.get("client_captured_at")
            or ""
        ),
        "hash": str(digest),
        "preview": preview,
        "source": source,
    }


def _evidence_traffic(directory: Path) -> list[dict[str, Any]]:
    """Read evidence files. Prefer index.json, else the single files."""
    evidence_dir = directory / "evidence"
    if not evidence_dir.is_dir():
        return []

    items: list[Any] = []
    index = evidence_dir / "index.json"
    if index.is_file():
        data = _read_json_any(index)
        if isinstance(data, list):
            items = data

    if not items:
        for path in sorted(evidence_dir.glob("*.json")):
            if path.name == "index.json":
                continue
            item = _read_json(path)
            if item is not None:
                items.append(item)

    records: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        record = _traffic_record(item, "evidence")
        if record is not None:
            records.append(record)
    return records


def load_traffic(directory: str | Path) -> dict[str, Any]:
    """Collect recorded exchanges from the run directory, read-only.

    Sources, in order: the recording proxy JSONL, the browser capture
    JSONL, and the evidence files. Only files that exist are read.
    """
    directory = Path(directory)
    records: list[dict[str, Any]] = []
    sources: list[str] = []

    seen = set()
    for name in TRAFFIC_FILES:
        path = directory / name
        if not path.is_file():
            continue
        seen.add(path.resolve())
        items = _read_jsonl(path)
        for item in items:
            label = str(item.get("source") or name.split(".")[0])
            record = _traffic_record(item, label)
            if record is not None:
                records.append(record)
        if items:
            sources.append(name)

    # Pick up other JSONL files that clearly hold recorded exchanges.
    try:
        extra = sorted(directory.glob("*.jsonl"))
    except OSError:
        extra = []
    for path in extra:
        if path.resolve() in seen:
            continue
        items = _read_jsonl(path)
        if not items:
            continue
        if not any(
            str(item.get("source") or "") in ("proxy", "browser", "client")
            for item in items
        ):
            continue
        sources.append(path.name)
        for item in items:
            record = _traffic_record(
                item, str(item.get("source") or path.stem)
            )
            if record is not None:
                records.append(record)

    evidence = _evidence_traffic(directory)
    if evidence:
        sources.append("evidence")
        records.extend(evidence)

    return {
        "records": records[:TRAFFIC_LIMIT],
        "total": len(records),
        "shown": min(len(records), TRAFFIC_LIMIT),
        "truncated": len(records) > TRAFFIC_LIMIT,
        "sources": sources,
    }


def load_run(
    engagement: dict[str, Any], data_dir: str | Path
) -> dict[str, Any]:
    """Build the full read-only view model for one run."""
    directory = run_dir(engagement, data_dir)
    report = _read_json(directory / "report.json") or {}

    graph = load_graph(directory / "graph.db", engagement)
    if graph is None:
        graph = load_graph(
            ROOT / "reports" / "graph.db", engagement, require_match=True
        )

    raw_findings = report.get("findings")
    if not isinstance(raw_findings, list) or not raw_findings:
        raw_findings = []
        if graph is not None:
            raw_findings = [
                {**node["payload"], "title": node["title"]}
                for node in graph["nodes"].get("finding", [])
            ]
    findings = [
        _normalize_finding(item)
        for item in raw_findings
        if isinstance(item, dict)
    ]

    grade = report.get("grade")
    score = report.get("score")
    if grade is None and findings:
        grade, score = grade_from_findings(findings)

    report_coverage = report.get("coverage")
    graph_coverage = graph.get("coverage") if graph is not None else None
    report_assets = (
        report_coverage.get("assets")
        if isinstance(report_coverage, dict)
        else None
    )

    if graph_coverage:
        coverage = _coverage_summary(graph_coverage, "graph")
    elif isinstance(report_assets, list) and report_assets:
        coverage = _coverage_summary(report_assets, "report")
    elif graph_coverage is not None:
        coverage = _coverage_summary(graph_coverage, "graph")
    else:
        coverage = _coverage_summary([], "none")

    report_html = directory / "report.html"
    evidence_count = 0
    if graph is not None:
        evidence_count = graph["counts"].get("evidence", 0)
    if not evidence_count:
        evidence_count = sum(
            1 for finding in findings if finding["evidence"].get("file")
        )

    requests = report.get("requests")
    traffic = load_traffic(directory)
    return {
        "id": engagement["id"],
        "name": engagement.get("name") or engagement["id"],
        "target": engagement.get("target_url") or "",
        "status": engagement.get("status") or "",
        "created_at": engagement.get("created_at") or "",
        "date": pretty_date(
            report.get("generated_at")
            or engagement.get("last_run_at")
            or engagement.get("created_at")
        ),
        "grade": grade or "",
        "score": score,
        "findings": findings,
        "findings_count": len(findings),
        "proven": int(report.get("proven") or 0),
        "coverage": coverage,
        "graph": graph,
        "traffic": traffic,
        "evidence_count": evidence_count,
        "requests": requests if isinstance(requests, dict) else {},
        "report_available": (
            engagement.get("status") == "done" and report_html.is_file()
        ),
        "report_url": f"/engagements/{engagement['id']}/report",
        "engagement_url": f"/engagements/{engagement['id']}",
    }


def list_runs(
    engagements: list[dict[str, Any]], data_dir: str | Path
) -> list[dict[str, Any]]:
    return [load_run(engagement, data_dir) for engagement in engagements]
