"""SQLite storage for the Breakpoint web app."""

from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    target_host TEXT NOT NULL,
    origin TEXT NOT NULL,
    verify_token TEXT NOT NULL,
    verify_url TEXT,
    max_requests INTEGER NOT NULL DEFAULT 120,
    target_type TEXT NOT NULL DEFAULT 'chat',
    skip_ownership INTEGER NOT NULL DEFAULT 0,
    verified_at TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    report_dir TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_engagements_user ON engagements(user_id);

CREATE TABLE IF NOT EXISTS settings (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, key)
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    command TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_servers_user ON mcp_servers(user_id);

CREATE TABLE IF NOT EXISTS chat_messages (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'user',
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_engagement
    ON chat_messages(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS approval_steps (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    decided_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    decided_at TEXT,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_steps_engagement
    ON approval_steps(engagement_id, status);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def now_precise() -> str:
    """Microsecond timestamp, so chat and approval order is stable."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


@contextmanager
def db(path: str | Path) -> Iterator[sqlite3.Connection]:
    conn = connect(path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with db(path) as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after the first schema to old databases."""
    columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(engagements)")
    }
    if "verify_url" not in columns:
        conn.execute("ALTER TABLE engagements ADD COLUMN verify_url TEXT")
    if "max_requests" not in columns:
        conn.execute(
            "ALTER TABLE engagements ADD COLUMN max_requests "
            "INTEGER NOT NULL DEFAULT 120"
        )
    if "target_type" not in columns:
        conn.execute(
            "ALTER TABLE engagements ADD COLUMN target_type "
            "TEXT NOT NULL DEFAULT 'chat'"
        )
    if "skip_ownership" not in columns:
        conn.execute(
            "ALTER TABLE engagements ADD COLUMN skip_ownership "
            "INTEGER NOT NULL DEFAULT 0"
        )


# -- users ---------------------------------------------------------------


def create_user(path: str | Path, email: str, password_hash: str) -> str:
    user_id = new_id("usr")
    with db(path) as conn:
        conn.execute(
            "INSERT INTO users (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (user_id, email, password_hash, now()),
        )
    return user_id


def get_user_by_email(path: str | Path, email: str) -> dict[str, Any] | None:
    with db(path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
    return dict(row) if row else None


def get_user(path: str | Path, user_id: str) -> dict[str, Any] | None:
    with db(path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return dict(row) if row else None


def record_failed_login(
    path: str | Path, user_id: str, locked_until: str | None
) -> None:
    with db(path) as conn:
        conn.execute(
            """
            UPDATE users
            SET failed_logins = failed_logins + 1,
                locked_until = COALESCE(?, locked_until)
            WHERE id = ?
            """,
            (locked_until, user_id),
        )


def reset_failed_login(path: str | Path, user_id: str) -> None:
    with db(path) as conn:
        conn.execute(
            "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?",
            (user_id,),
        )


# -- sessions ------------------------------------------------------------


def create_session(
    path: str | Path,
    user_id: str,
    token_hash: str,
    csrf_token: str,
    expires_at: str,
) -> None:
    with db(path) as conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (token_hash, user_id, csrf_token, now(), expires_at),
        )


def get_session(path: str | Path, token_hash: str) -> dict[str, Any] | None:
    with db(path) as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?",
            (token_hash, now()),
        ).fetchone()
    return dict(row) if row else None


def delete_session(path: str | Path, token_hash: str) -> None:
    with db(path) as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def delete_user_sessions(path: str | Path, user_id: str) -> None:
    with db(path) as conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


# -- engagements ---------------------------------------------------------


def create_engagement(
    path: str | Path,
    user_id: str,
    name: str,
    target_url: str,
    target_host: str,
    origin: str,
    verify_token: str,
    verify_url: str | None = None,
    max_requests: int = 120,
    target_type: str = "chat",
    skip_ownership: bool = False,
) -> str:
    engagement_id = new_id("eng")
    with db(path) as conn:
        conn.execute(
            """
            INSERT INTO engagements
                (id, user_id, name, target_url, target_host, origin,
                 verify_token, verify_url, max_requests, target_type,
                 skip_ownership, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                engagement_id,
                user_id,
                name,
                target_url,
                target_host,
                origin,
                verify_token,
                verify_url,
                int(max_requests),
                target_type,
                1 if skip_ownership else 0,
                now(),
            ),
        )
    return engagement_id


def get_engagement(
    path: str | Path, engagement_id: str, user_id: str | None = None
) -> dict[str, Any] | None:
    query = "SELECT * FROM engagements WHERE id = ?"
    params: list[Any] = [engagement_id]
    if user_id is not None:
        query += " AND user_id = ?"
        params.append(user_id)

    with db(path) as conn:
        row = conn.execute(query, params).fetchone()
    return dict(row) if row else None


def list_engagements(path: str | Path, user_id: str) -> list[dict[str, Any]]:
    with db(path) as conn:
        rows = conn.execute(
            "SELECT * FROM engagements WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def set_verified(path: str | Path, engagement_id: str) -> None:
    with db(path) as conn:
        conn.execute(
            "UPDATE engagements SET verified_at = ?, status = 'verified' WHERE id = ?",
            (now(), engagement_id),
        )


def set_status(
    path: str | Path,
    engagement_id: str,
    status: str,
    error: str | None = None,
    report_dir: str | None = None,
    touch_run: bool = False,
) -> None:
    with db(path) as conn:
        conn.execute(
            """
            UPDATE engagements
            SET status = ?,
                error = ?,
                report_dir = COALESCE(?, report_dir),
                last_run_at = CASE WHEN ? THEN ? ELSE last_run_at END
            WHERE id = ?
            """,
            (status, error, report_dir, 1 if touch_run else 0, now(), engagement_id),
        )


# -- chat thread ---------------------------------------------------------


def add_message(
    path: str | Path,
    engagement_id: str,
    user_id: str,
    role: str,
    body: str,
) -> str:
    message_id = new_id("msg")
    with db(path) as conn:
        conn.execute(
            """
            INSERT INTO chat_messages
                (id, engagement_id, user_id, role, body, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (message_id, engagement_id, user_id, role, body, now_precise()),
        )
    return message_id


def list_messages(
    path: str | Path, engagement_id: str
) -> list[dict[str, Any]]:
    with db(path) as conn:
        rows = conn.execute(
            """
            SELECT m.*, u.email AS author_email
            FROM chat_messages m
            LEFT JOIN users u ON u.id = m.user_id
            WHERE m.engagement_id = ?
            ORDER BY m.created_at, m.rowid
            """,
            (engagement_id,),
        ).fetchall()
    return [dict(row) for row in rows]


# -- approval steps ------------------------------------------------------


def create_step(
    path: str | Path,
    engagement_id: str,
    title: str,
    detail: str = "",
) -> str:
    step_id = new_id("step")
    with db(path) as conn:
        conn.execute(
            """
            INSERT INTO approval_steps
                (id, engagement_id, title, detail, status, created_at)
            VALUES (?, ?, ?, ?, 'pending', ?)
            """,
            (step_id, engagement_id, title, detail, now_precise()),
        )
    return step_id


def get_step(
    path: str | Path, step_id: str, engagement_id: str
) -> dict[str, Any] | None:
    with db(path) as conn:
        row = conn.execute(
            "SELECT * FROM approval_steps WHERE id = ? AND engagement_id = ?",
            (step_id, engagement_id),
        ).fetchone()
    return dict(row) if row else None


def list_steps(
    path: str | Path, engagement_id: str, status: str | None = None
) -> list[dict[str, Any]]:
    query = "SELECT * FROM approval_steps WHERE engagement_id = ?"
    params: list[Any] = [engagement_id]
    if status is not None:
        query += " AND status = ?"
        params.append(status)
    query += " ORDER BY created_at, rowid"

    with db(path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def decide_step(
    path: str | Path,
    engagement_id: str,
    step_id: str,
    user_id: str,
    decision: str,
    note: str = "",
) -> bool:
    """Record an approve or deny decision on a pending step.

    Returns False if the step is missing, already decided, or the
    decision is not one of the two allowed values.
    """
    if decision not in ("approved", "denied"):
        return False

    with db(path) as conn:
        cursor = conn.execute(
            """
            UPDATE approval_steps
            SET status = ?, decided_by = ?, decided_at = ?, note = ?
            WHERE id = ? AND engagement_id = ? AND status = 'pending'
            """,
            (
                decision,
                user_id,
                now_precise(),
                note,
                step_id,
                engagement_id,
            ),
        )
        return cursor.rowcount == 1


def list_thread(
    path: str | Path, engagement_id: str
) -> list[dict[str, Any]]:
    """Messages and decided approvals, oldest first, for one run."""
    items: list[dict[str, Any]] = []

    for message in list_messages(path, engagement_id):
        items.append(
            {
                "kind": "message",
                "id": message["id"],
                "role": message["role"],
                "body": message["body"],
                "created_at": message["created_at"],
                "author_email": message.get("author_email") or "",
            }
        )

    with db(path) as conn:
        rows = conn.execute(
            """
            SELECT s.*, u.email AS approver_email
            FROM approval_steps s
            LEFT JOIN users u ON u.id = s.decided_by
            WHERE s.engagement_id = ? AND s.status IN ('approved', 'denied')
            ORDER BY s.decided_at, s.rowid
            """,
            (engagement_id,),
        ).fetchall()

    for row in rows:
        step = dict(row)
        items.append(
            {
                "kind": "approval",
                "id": step["id"],
                "decision": step["status"],
                "step_title": step["title"],
                "note": step["note"] or "",
                "created_at": step["decided_at"] or "",
                "approver_email": step.get("approver_email") or "",
            }
        )

    items.sort(key=lambda item: (item["created_at"], item["id"]))
    return items


# -- settings ------------------------------------------------------------

DEFAULT_SETTINGS = {
    "llm_provider": "deepseek",
    "llm_model": "deepseek-v4.1-flash-1017-uncensored",
    "llm_base_url": "https://sableapi.com/v1/chat/completions",
}


def get_settings(path: str | Path, user_id: str) -> dict[str, str]:
    """Per-user settings with defaults for anything not saved yet."""
    values = dict(DEFAULT_SETTINGS)
    with db(path) as conn:
        rows = conn.execute(
            "SELECT key, value FROM settings WHERE user_id = ?", (user_id,)
        ).fetchall()
    for row in rows:
        values[row["key"]] = row["value"]
    return values


def save_settings(
    path: str | Path, user_id: str, values: dict[str, str]
) -> None:
    with db(path) as conn:
        for key, value in values.items():
            conn.execute(
                """
                INSERT INTO settings (user_id, key, value)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, key)
                DO UPDATE SET value = excluded.value
                """,
                (user_id, key, value),
            )


def list_mcp_servers(path: str | Path, user_id: str) -> list[dict[str, Any]]:
    with db(path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM mcp_servers WHERE user_id = ?
            ORDER BY created_at, rowid
            """,
            (user_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def add_mcp_server(
    path: str | Path, user_id: str, name: str, command: str
) -> str:
    server_id = new_id("mcp")
    with db(path) as conn:
        conn.execute(
            """
            INSERT INTO mcp_servers (id, user_id, name, command, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (server_id, user_id, name, command, now()),
        )
    return server_id


def delete_mcp_server(
    path: str | Path, user_id: str, server_id: str
) -> bool:
    with db(path) as conn:
        cursor = conn.execute(
            "DELETE FROM mcp_servers WHERE id = ? AND user_id = ?",
            (server_id, user_id),
        )
        return cursor.rowcount == 1
