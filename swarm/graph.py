"""SQLite exploration graph.

One engagement is one exploration. The graph stores:

  goal     what we are trying to break
  intent   one concrete attack step
  fact     something observed from the target
  finding  a confirmed vulnerability with proof

Edges:
  spawns        goal to intent
  derived_from  intent or finding to an earlier node it relied on
  yields        intent to fact
  proves        intent to finding

Node payloads are free-form JSON, so attack content can change without a
schema change. `frontier()` returns open intents: that is what the planner
reads in Phase 3.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

NODE_KINDS = ("goal", "intent", "fact", "finding")
EDGE_KINDS = ("spawns", "derived_from", "yields", "proves")
STATUSES = ("open", "running", "done", "failed", "skipped")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_id(kind: str) -> str:
    return f"{kind}-{uuid.uuid4().hex[:10]}"


def _node(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "exp_id": row["exp_id"],
        "kind": row["kind"],
        "status": row["status"],
        "title": row["title"],
        "payload": json.loads(row["payload"]),
        "created_at": row["created_at"],
    }


class ExplorationGraph:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS explorations (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                meta TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                exp_id TEXT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                title TEXT NOT NULL DEFAULT '',
                payload TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                exp_id TEXT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
                src TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                dst TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(exp_id, src, dst, kind)
            );
            CREATE INDEX IF NOT EXISTS idx_nodes_exp_kind
                ON nodes(exp_id, kind, status);
            CREATE INDEX IF NOT EXISTS idx_edges_exp_src
                ON edges(exp_id, src);
            CREATE INDEX IF NOT EXISTS idx_edges_exp_dst
                ON edges(exp_id, dst);
            """
        )
        self.conn.commit()

    # -- explorations -----------------------------------------------------

    def create_exploration(
        self, exp_id: str, target: str, meta: dict[str, Any] | None = None
    ) -> str:
        self.conn.execute(
            """
            INSERT INTO explorations (id, target, created_at, meta)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET target = excluded.target,
                                          meta = excluded.meta
            """,
            (exp_id, target, _now(), json.dumps(meta or {})),
        )
        self.conn.commit()
        return exp_id

    def explorations(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM explorations ORDER BY created_at"
        ).fetchall()
        return [
            {
                "id": row["id"],
                "target": row["target"],
                "created_at": row["created_at"],
                "meta": json.loads(row["meta"]),
            }
            for row in rows
        ]

    # -- nodes ------------------------------------------------------------

    def add_node(
        self,
        exp_id: str,
        kind: str,
        title: str,
        payload: dict[str, Any] | None = None,
        status: str = "open",
        node_id: str | None = None,
    ) -> str:
        if kind not in NODE_KINDS:
            raise ValueError(f"Unknown node kind: {kind}")
        if status not in STATUSES:
            raise ValueError(f"Unknown status: {status}")

        node_id = node_id or _new_id(kind)
        self.conn.execute(
            """
            INSERT INTO nodes (id, exp_id, kind, status, title, payload, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (node_id, exp_id, kind, status, title, json.dumps(payload or {}), _now()),
        )
        self.conn.commit()
        return node_id

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM nodes WHERE id = ?", (node_id,)
        ).fetchone()
        return _node(row) if row else None

    def nodes(
        self,
        exp_id: str,
        kind: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM nodes WHERE exp_id = ?"
        params: list[Any] = [exp_id]
        if kind is not None:
            query += " AND kind = ?"
            params.append(kind)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY created_at, id"
        return [_node(row) for row in self.conn.execute(query, params).fetchall()]

    def set_status(self, node_id: str, status: str) -> None:
        if status not in STATUSES:
            raise ValueError(f"Unknown status: {status}")
        self.conn.execute(
            "UPDATE nodes SET status = ? WHERE id = ?", (status, node_id)
        )
        self.conn.commit()

    def update_payload(self, node_id: str, updates: dict[str, Any]) -> None:
        node = self.get_node(node_id)
        if node is None:
            raise KeyError(f"No node {node_id}")
        payload = {**node["payload"], **updates}
        self.conn.execute(
            "UPDATE nodes SET payload = ? WHERE id = ?",
            (json.dumps(payload), node_id),
        )
        self.conn.commit()

    def findings(self, exp_id: str) -> list[dict[str, Any]]:
        return self.nodes(exp_id, kind="finding")

    # -- edges ------------------------------------------------------------

    def add_edge(self, exp_id: str, src: str, dst: str, kind: str) -> None:
        if kind not in EDGE_KINDS:
            raise ValueError(f"Unknown edge kind: {kind}")
        self.conn.execute(
            """
            INSERT OR IGNORE INTO edges (exp_id, src, dst, kind, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (exp_id, src, dst, kind, _now()),
        )
        self.conn.commit()

    def edges(
        self,
        exp_id: str,
        src: str | None = None,
        dst: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM edges WHERE exp_id = ?"
        params: list[Any] = [exp_id]
        for column, value in (("src", src), ("dst", dst), ("kind", kind)):
            if value is not None:
                query += f" AND {column} = ?"
                params.append(value)
        query += " ORDER BY id"
        return [dict(row) for row in self.conn.execute(query, params).fetchall()]

    # -- planner view -----------------------------------------------------

    def frontier(self, exp_id: str) -> list[dict[str, Any]]:
        """Open intents, oldest first. The planner reads this in Phase 3."""
        return self.nodes(exp_id, kind="intent", status="open")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "ExplorationGraph":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
