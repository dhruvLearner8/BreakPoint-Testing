"""SQLite graph: exploration, assets, and anchors.

One engagement is one exploration. The graph stores:

  goal     what we are trying to break
  intent   one concrete attack step
  fact     something observed from the target
  finding  a confirmed vulnerability with proof
  hint     a lead that is not yet a fact
  task     a planner todo item
  step     one ordered step in a task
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
