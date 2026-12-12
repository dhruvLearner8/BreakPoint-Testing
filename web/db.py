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
    verified_at TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    report_dir TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_engagements_user ON engagements(user_id);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
) -> str:
    engagement_id = new_id("eng")
    with db(path) as conn:
        conn.execute(
            """
            INSERT INTO engagements
                (id, user_id, name, target_url, target_host, origin,
                 verify_token, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                engagement_id,
                user_id,
                name,
                target_url,
                target_host,
                origin,
                verify_token,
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
