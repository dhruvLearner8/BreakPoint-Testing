"""SQLite graph: exploration, assets, and anchors.

One engagement is one exploration. The graph stores:

  goal     what we are trying to break
  intent   one concrete attack step
  fact     something observed from the target
  finding  a confirmed vulnerability with proof
  hint     a lead that is not yet a fact
  task     a planner todo item
  step     one ordered step in a task
  trace    a worker's record of what it tried and saw
  evidence a captured request/response or tool log
  verdict  a judge decision
  report   a finished deliverable

Assets are separate from exploration nodes:

  asset    domain, subdomain, ip, service, app, endpoint, tool,
           data_store, identity

Edges:
  spawns        goal to intent
  derived_from  intent or finding to an earlier node it relied on
  yields        intent to fact
  proves        intent to finding
  depends_on    node to a prerequisite node or fact
  next          step to the next step
  assigned_to   intent to an agent
  produces      intent to evidence
  judges        verdict to finding
  supersedes    new node replaces an old one
  blocks        node prevents another node

Anchors link exploration nodes to assets. They power coverage: which
assets were tested, and which were not. `frontier()` returns open intents:
that is what the planner reads.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from swarm.schema import (
    AnchorRelation,
    AssetKind,
    EdgeKind,
    IntentStatus,
    NodeKind,
)

NODE_KINDS = tuple(kind.value for kind in NodeKind)
EDGE_KINDS = tuple(kind.value for kind in EdgeKind)
ASSET_KINDS = tuple(kind.value for kind in AssetKind)
ANCHOR_RELATIONS = tuple(relation.value for relation in AnchorRelation)
STATUSES = tuple(status.value for status in IntentStatus)
STEP_STATUSES = ("pending", "ready", "done")
ALL_STATUSES = tuple(dict.fromkeys(STATUSES + STEP_STATUSES))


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


def _asset(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "exp_id": row["exp_id"],
        "kind": row["kind"],
        "key": row["key"],
        "parent_id": row["parent_id"],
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
            CREATE TABLE IF NOT EXISTS assets (
                id TEXT PRIMARY KEY,
                exp_id TEXT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                key TEXT NOT NULL,
                parent_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
                payload TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                UNIQUE(exp_id, kind, key)
            );
            CREATE TABLE IF NOT EXISTS anchors (
                node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                relation TEXT NOT NULL DEFAULT 'tested',
                created_at TEXT NOT NULL,
                PRIMARY KEY (node_id, asset_id)
            );
            CREATE INDEX IF NOT EXISTS idx_assets_exp_kind
                ON assets(exp_id, kind);
            CREATE INDEX IF NOT EXISTS idx_anchors_asset
                ON anchors(asset_id);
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

    # -- assets and anchors ----------------------------------------------

    def add_asset(
        self,
        exp_id: str,
        kind: str,
        key: str,
        parent_id: str | None = None,
        payload: dict[str, Any] | None = None,
        asset_id: str | None = None,
    ) -> str:
        """Add or update an asset. Returns the stable asset id.

        Assets are unique per exploration, kind and key, so repeated
        observations of the same endpoint do not create duplicates.
        """
        if kind not in ASSET_KINDS:
            raise ValueError(f"Unknown asset kind: {kind}")
        if not key:
            raise ValueError("Asset key must not be empty.")

        asset_id = asset_id or _new_id("asset")
        self.conn.execute(
            """
            INSERT INTO assets (id, exp_id, kind, key, parent_id, payload, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(exp_id, kind, key) DO UPDATE SET
                payload = excluded.payload,
                parent_id = COALESCE(excluded.parent_id, assets.parent_id)
            """,
            (
                asset_id,
                exp_id,
                kind,
                key,
                parent_id,
                json.dumps(payload or {}),
                _now(),
            ),
        )
        self.conn.commit()
        row = self.conn.execute(
            "SELECT id FROM assets WHERE exp_id = ? AND kind = ? AND key = ?",
            (exp_id, kind, key),
        ).fetchone()
        return row["id"]

    def get_asset(self, asset_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM assets WHERE id = ?", (asset_id,)
        ).fetchone()
        return _asset(row) if row else None

    def assets(
        self, exp_id: str, kind: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM assets WHERE exp_id = ?"
        params: list[Any] = [exp_id]
        if kind is not None:
            query += " AND kind = ?"
            params.append(kind)
        query += " ORDER BY created_at, id"
        return [_asset(row) for row in self.conn.execute(query, params).fetchall()]

    def link_anchor(
        self, node_id: str, asset_id: str, relation: str = "tested"
    ) -> None:
        """Tie an exploration node to an asset. Idempotent per pair.

        `relation` says why the link exists: tested, uses, evidence,
        owns, or reaches. Coverage counts only `tested`.
        """
        if relation not in ANCHOR_RELATIONS:
            raise ValueError(f"Unknown anchor relation: {relation}")
        self.conn.execute(
            """
            INSERT INTO anchors (node_id, asset_id, relation, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(node_id, asset_id) DO UPDATE SET
                relation = excluded.relation
            """,
            (node_id, asset_id, relation, _now()),
        )
        self.conn.commit()

    def assets_for_node(
        self, node_id: str, relation: str | None = None
    ) -> list[dict[str, Any]]:
        query = """
            SELECT a.* FROM assets a
            JOIN anchors an ON an.asset_id = a.id
            WHERE an.node_id = ?
        """
        params: list[Any] = [node_id]
        if relation is not None:
            query += " AND an.relation = ?"
            params.append(relation)
        query += " ORDER BY a.created_at, a.id"
        rows = self.conn.execute(query, params).fetchall()
        return [_asset(row) for row in rows]

    def nodes_for_asset(
        self, asset_id: str, relation: str | None = None
    ) -> list[dict[str, Any]]:
        query = """
            SELECT n.* FROM nodes n
            JOIN anchors an ON an.node_id = n.id
            WHERE an.asset_id = ?
        """
        params: list[Any] = [asset_id]
        if relation is not None:
            query += " AND an.relation = ?"
            params.append(relation)
        query += " ORDER BY n.created_at, n.id"
        rows = self.conn.execute(query, params).fetchall()
        return [_node(row) for row in rows]

    def coverage(self, exp_id: str) -> list[dict[str, Any]]:
        """Per-asset coverage: intents and findings anchored to each asset."""
        rows = self.conn.execute(
            """
            SELECT a.id, a.kind, a.key,
                   SUM(CASE WHEN n.kind = 'intent' THEN 1 ELSE 0 END) AS intents,
                   SUM(CASE WHEN n.kind = 'finding' THEN 1 ELSE 0 END) AS findings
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
        return [
            {
                "asset_id": row["id"],
                "kind": row["kind"],
                "key": row["key"],
                "intents": int(row["intents"] or 0),
                "findings": int(row["findings"] or 0),
                "tested": int(row["intents"] or 0) > 0,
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
        if status not in ALL_STATUSES:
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
        if status not in ALL_STATUSES:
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

    def claim_intent(
        self,
        intent_id: str,
        owner: str,
        lease_seconds: int = 60,
        max_attempts: int = 3,
    ) -> bool:
        """Claim one intent atomically. Returns True if this caller won.

        The status check and the write happen in one UPDATE, so two
        workers cannot claim the same intent.
        """
        node = self.get_node(intent_id)
        if node is None or node["kind"] != "intent":
            return False
        if node["status"] not in ("open", "queued"):
            return False

        attempt = int(node["payload"].get("attempt", 0)) + 1
        if attempt > max_attempts:
            self.set_status(intent_id, "failed")
            return False

        lease_until = (
            datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
        ).isoformat(timespec="seconds")
        cursor = self.conn.execute(
            """
            UPDATE nodes
            SET status = 'claimed',
                payload = json_set(
                    payload,
                    '$.owner', ?,
                    '$.lease_until', ?,
                    '$.attempt', ?
                )
            WHERE id = ? AND status IN ('open', 'queued')
            """,
            (owner, lease_until, attempt, intent_id),
        )
        self.conn.commit()
        return cursor.rowcount == 1

    def heartbeat(
        self, intent_id: str, owner: str, lease_seconds: int = 60
    ) -> bool:
        """Extend a claim. Returns False if the caller no longer owns it."""
        lease_until = (
            datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
        ).isoformat(timespec="seconds")
        cursor = self.conn.execute(
            """
            UPDATE nodes
            SET payload = json_set(payload, '$.lease_until', ?)
            WHERE id = ? AND status = 'claimed'
              AND json_extract(payload, '$.owner') = ?
            """,
            (lease_until, intent_id, owner),
        )
        self.conn.commit()
        return cursor.rowcount == 1

    def release_intent(self, intent_id: str, status: str = "done") -> None:
        if status not in ("done", "failed", "skipped"):
            raise ValueError(f"Unknown release status: {status}")
        self.conn.execute(
            """
            UPDATE nodes
            SET status = ?,
                payload = json_remove(payload, '$.lease_until')
            WHERE id = ?
            """,
            (status, intent_id),
        )
        self.conn.commit()

    def expire_leases(
        self, exp_id: str, max_attempts: int = 3
    ) -> list[str]:
        """Requeue or fail claims whose lease has run out."""
        now = datetime.now(timezone.utc)
        rows = self.conn.execute(
            """
            SELECT id, payload FROM nodes
            WHERE exp_id = ? AND kind = 'intent' AND status = 'claimed'
            """,
            (exp_id,),
        ).fetchall()

        expired: list[str] = []
        for row in rows:
            payload = json.loads(row["payload"])
            lease = payload.get("lease_until")
            if not lease:
                continue
            try:
                lease_at = datetime.fromisoformat(lease)
            except ValueError:
                continue
            if lease_at > now:
                continue

            attempt = int(payload.get("attempt", 1))
            status = "queued" if attempt < max_attempts else "failed"
            self.conn.execute(
                """
                UPDATE nodes
                SET status = ?,
                    payload = json_remove(
                        json_set(payload, '$.expired_at', ?),
                        '$.lease_until'
                    )
                WHERE id = ?
                """,
                (status, now.isoformat(timespec="seconds"), row["id"]),
            )
            expired.append(row["id"])
        self.conn.commit()
        return expired

    def findings(self, exp_id: str) -> list[dict[str, Any]]:
        return self.nodes(exp_id, kind="finding")

    # -- todolist: tasks and ordered steps --------------------------------

    def create_task(
        self,
        exp_id: str,
        title: str,
        goal_id: str | None = None,
        payload: dict[str, Any] | None = None,
        task_id: str | None = None,
    ) -> str:
        """Create a planner todo item. Links it to its goal when given."""
        data = dict(payload or {})
        if goal_id:
            data["goal_id"] = goal_id
        task_id = self.add_node(
            exp_id, "task", title, data, status="open", node_id=task_id
        )
        if goal_id:
            self.add_edge(exp_id, goal_id, task_id, "spawns")
        return task_id

    def add_step(
        self,
        exp_id: str,
        task_id: str,
        order: int,
        action: str,
        depends_on: list[str] | None = None,
        payload: dict[str, Any] | None = None,
        step_id: str | None = None,
    ) -> str:
        """Add one ordered step to a task.

        A step with no prerequisites starts as `ready`. A step with
        prerequisites starts as `pending` and is released once every
        prerequisite is done. `depends_on` edges record the prerequisites.
        """
        task = self.get_node(task_id)
        if task is None or task["kind"] != "task":
            raise KeyError(f"No task {task_id}")

        depends_on = list(depends_on or [])
        for prereq in depends_on:
            if self.get_node(prereq) is None:
                raise KeyError(f"No prerequisite {prereq}")

        status = "pending" if depends_on else "ready"
        data = {
            **dict(payload or {}),
            "task_id": task_id,
            "order": order,
            "action": action,
            "depends_on": depends_on,
        }
        step_id = self.add_node(
            exp_id, "step", action, data, status=status, node_id=step_id
        )
        self.add_edge(exp_id, task_id, step_id, "spawns")
        for prereq in depends_on:
            self.add_edge(exp_id, step_id, prereq, "depends_on")

        previous = [
            step
            for step in self._task_steps(exp_id, task_id)
            if step["id"] != step_id
            and int(step["payload"].get("order", 0)) < int(order)
        ]
        if previous:
            previous.sort(key=lambda step: step["payload"].get("order", 0))
            self.add_edge(exp_id, previous[-1]["id"], step_id, "next")
        return step_id

    def release_ready_steps(
        self, exp_id: str, task_id: str | None = None
    ) -> list[str]:
        """Flip pending steps to ready when all prerequisites are done."""
        query = (
            "SELECT * FROM nodes WHERE exp_id = ? AND kind = 'step' "
            "AND status = 'pending'"
        )
        params: list[Any] = [exp_id]
        if task_id is not None:
            query += " AND json_extract(payload, '$.task_id') = ?"
            params.append(task_id)
        query += " ORDER BY json_extract(payload, '$.order'), created_at, id"

        released: list[str] = []
        for row in self.conn.execute(query, params).fetchall():
            payload = json.loads(row["payload"])
            prereqs = payload.get("depends_on") or []
            if all(self._step_is_done(prereq) for prereq in prereqs):
                self.set_status(row["id"], "ready")
                released.append(row["id"])
        return released

    def mark_step_done(self, exp_id: str, step_id: str) -> list[str]:
        """Mark a step done and release the next eligible step(s).

        Returns the ids of the steps that became ready. When every step
        in the task is done, the task itself is marked done.
        """
        step = self.get_node(step_id)
        if step is None or step["kind"] != "step":
            raise KeyError(f"No step {step_id}")
        self.set_status(step_id, "done")

        task_id = step["payload"].get("task_id")
        released = self.release_ready_steps(exp_id, task_id)

        if task_id:
            steps = self._task_steps(exp_id, task_id)
            if steps and all(step["status"] == "done" for step in steps):
                self.set_status(task_id, "done")
        return released

    def todolist(self, exp_id: str) -> list[dict[str, Any]]:
        """Tasks with their ordered steps. The planner reads this."""
        todo: list[dict[str, Any]] = []
        for task in self.nodes(exp_id, kind="task"):
            steps = self._task_steps(exp_id, task["id"])
            todo.append(
                {
                    "id": task["id"],
                    "title": task["title"],
                    "status": task["status"],
                    "goal_id": task["payload"].get("goal_id"),
                    "steps": [
                        {
                            "id": step["id"],
                            "title": step["title"],
                            "status": step["status"],
                            "order": step["payload"].get("order"),
                            "action": step["payload"].get("action"),
                            "depends_on": step["payload"].get("depends_on", []),
                        }
                        for step in steps
                    ],
                }
            )
        return todo

    def _task_steps(
        self, exp_id: str, task_id: str
    ) -> list[dict[str, Any]]:
        steps = [
            step
            for step in self.nodes(exp_id, kind="step")
            if step["payload"].get("task_id") == task_id
        ]
        steps.sort(
            key=lambda step: (
                int(step["payload"].get("order", 0)),
                step["created_at"],
                step["id"],
            )
        )
        return steps

    def _step_is_done(self, step_id: str) -> bool:
        node = self.get_node(step_id)
        return node is not None and node["status"] == "done"

    # -- worker traces -----------------------------------------------------

    def record_trace(
        self,
        exp_id: str,
        summary: str,
        payload: dict[str, Any] | None = None,
        intent_id: str | None = None,
        worker: str | None = None,
        trace_id: str | None = None,
    ) -> str:
        """Store one worker trace: a summary plus free-form payload.

        A trace is linked back to its intent with `derived_from` when an
        intent is given, so the graph keeps the full story.
        """
        data = {
            "summary": summary,
            "worker": worker,
            "intent_id": intent_id,
            "data": dict(payload or {}),
        }
        trace_id = self.add_node(
            exp_id, "trace", summary, data, status="done", node_id=trace_id
        )
        if intent_id and self.get_node(intent_id) is not None:
            self.add_edge(exp_id, trace_id, intent_id, "derived_from")
        return trace_id

    def search_traces(
        self, exp_id: str, query: str = ""
    ) -> list[dict[str, Any]]:
        """Search trace summaries and payloads. Empty query returns all."""
        text = (query or "").strip()
        if text:
            pattern = f"%{text}%"
            rows = self.conn.execute(
                """
                SELECT * FROM nodes
                WHERE exp_id = ? AND kind = 'trace'
                  AND (title LIKE ? OR payload LIKE ?)
                ORDER BY created_at, id
                """,
                (exp_id, pattern, pattern),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT * FROM nodes
                WHERE exp_id = ? AND kind = 'trace'
                ORDER BY created_at, id
                """,
                (exp_id,),
            ).fetchall()
        return [_node(row) for row in rows]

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
        """Open or queued intents, oldest first. The planner reads this."""
        rows = self.conn.execute(
            """
            SELECT * FROM nodes
            WHERE exp_id = ? AND kind = 'intent'
              AND status IN ('open', 'queued')
            ORDER BY created_at, id
            """,
            (exp_id,),
        ).fetchall()
        return [_node(row) for row in rows]

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "ExplorationGraph":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
