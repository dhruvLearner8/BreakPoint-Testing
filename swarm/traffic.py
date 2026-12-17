"""Recorded target traffic and evidence binding.

Every request the URL tools send to a target is recorded here: method, URL,
request headers and body, response status, headers and body, plus a hash of
the response. Each exchange gets a stable ``traffic_id``.

A finding or fact can then bind to one exchange by id. Binding checks that
the evidence quote actually appears in the recorded exchange (response body,
response headers, request body, or URL). A finding with no bound exchange,
or whose quote is not in the bound exchange, stays "claimed only" and cannot
close a goal.

Standard library only (SQLite).
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_STORED_BODY = 200_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clip(text: Any, limit: int = MAX_STORED_BODY) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    value = str(text)
    return value if len(value) <= limit else value[:limit]


def _norm(text: Any) -> str:
    return " ".join(str(text or "").split()).lower()


_LINE_LABEL = re.compile(
    r"^(?:response(?:\s*body)?|reply|output|body|result|answer|evidence|proof)"
    r"\s*[:=\-]\s*",
    re.IGNORECASE,
)


def _evidence_needles(evidence: str) -> list[str]:
    """The quote itself, then each cleaned line and each ellipsis piece."""
    needles: list[str] = []

    def add(text: str) -> None:
        normalized = _norm(text)
        if len(normalized) >= 8 and normalized not in needles:
            needles.append(normalized)

    add(evidence)
    for line in evidence.splitlines():
        cleaned = line.strip().strip("`\"' ")
        cleaned = _LINE_LABEL.sub("", cleaned).strip().strip("`\"' ")
        add(cleaned)
        for piece in re.split(r"\.\.\.|…", cleaned):
            add(piece.strip().strip("`\"' "))
    return needles


def evidence_matches(traffic: dict[str, Any], evidence: str) -> tuple[bool, str]:
    """Check whether the evidence quote appears in a recorded exchange.

    Returns ``(matched, field)``. Checks the whole quote first, then each
    line of 8+ characters, against the response body, response headers,
    request body, and URL.
    """
    if not evidence or not evidence.strip():
        return False, ""
    fields = [
        ("response_body", traffic.get("response_body", "")),
        (
            "response_headers",
            json.dumps(traffic.get("response_headers") or {}, default=str),
        ),
        ("request_body", traffic.get("request_body", "")),
        ("url", traffic.get("url", "")),
    ]
    for needle in _evidence_needles(evidence):
        if not needle:
            continue
        for name, value in fields:
            if needle in _norm(value):
                return True, name
    return False, ""


class TrafficStore:
    """SQLite store of recorded HTTP exchanges, safe across threads."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = ":memory:" if path is None else str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            if self.path != ":memory:":
                self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.execute("PRAGMA busy_timeout = 5000")
        except sqlite3.DatabaseError:
            pass
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS traffic (
                id TEXT PRIMARY KEY,
                exp_id TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'http',
                method TEXT NOT NULL DEFAULT 'GET',
                url TEXT NOT NULL,
                request_headers TEXT NOT NULL DEFAULT '{}',
                request_body TEXT NOT NULL DEFAULT '',
                status INTEGER NOT NULL DEFAULT 0,
                response_headers TEXT NOT NULL DEFAULT '{}',
                response_body TEXT NOT NULL DEFAULT '',
                response_sha256 TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_traffic_exp ON traffic(exp_id, created_at);
            """
        )
        self.conn.commit()

    def record(
        self,
        exp_id: str,
        method: str,
        url: str,
        request_headers: dict[str, Any] | None = None,
        request_body: str = "",
        status: int = 0,
        response_headers: dict[str, Any] | None = None,
        response_body: str = "",
        actor: str = "",
        kind: str = "http",
    ) -> str:
        traffic_id = f"traffic-{uuid.uuid4().hex[:10]}"
        body = _clip(response_body)
        row = (
            traffic_id,
            exp_id,
            kind,
            method.upper(),
            url,
            json.dumps(request_headers or {}, default=str)[:20000],
            _clip(request_body),
            int(status),
            json.dumps(response_headers or {}, default=str)[:20000],
            body,
            hashlib.sha256(body.encode("utf-8")).hexdigest(),
            actor,
            _now(),
        )
        with self._lock:
            self.conn.execute(
                "INSERT INTO traffic VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                row,
            )
            self.conn.commit()
        return traffic_id

    def _row(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        try:
            data["request_headers"] = json.loads(data.get("request_headers") or "{}")
        except json.JSONDecodeError:
            data["request_headers"] = {}
        try:
            data["response_headers"] = json.loads(data.get("response_headers") or "{}")
        except json.JSONDecodeError:
            data["response_headers"] = {}
        return data

    def get(self, traffic_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM traffic WHERE id = ?", (str(traffic_id),)
            ).fetchone()
        return self._row(row)

    def recent(
        self, exp_id: str, actor: str | None = None, limit: int = 1
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM traffic WHERE exp_id = ?"
        params: list[Any] = [exp_id]
        if actor:
            query += " AND actor = ?"
            params.append(actor)
        query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(max(1, int(limit)))
        with self._lock:
            rows = self.conn.execute(query, params).fetchall()
        return [self._row(row) for row in rows if row is not None]

    def count(self, exp_id: str) -> int:
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) AS n FROM traffic WHERE exp_id = ?", (exp_id,)
            ).fetchone()
        return int(row["n"]) if row else 0

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass
