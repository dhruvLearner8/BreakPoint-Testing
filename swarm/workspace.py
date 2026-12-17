"""Per-run workspace for the general URL agent.

A workspace is one folder the agent can read and write. Everything is kept
inside it: notes, saved responses, scratch files, and the transcript. Paths
are resolved under the root, so ``../`` cannot escape.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class Workspace:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "http").mkdir(exist_ok=True)
        (self.root / "files").mkdir(exist_ok=True)

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def resolve(self, path: str) -> Path:
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Path must be a non-empty string.")
        candidate = (self.root / path).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise ValueError(f"Path escapes the workspace: {path}")
        return candidate

    def write(self, path: str, content: str, append: bool = False) -> str:
        target = self.resolve(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with target.open(mode, encoding="utf-8") as handle:
            handle.write(content)
        return str(target.relative_to(self.root))

    def read(self, path: str, limit: int = 20000) -> str:
        target = self.resolve(path)
        if not target.is_file():
            raise FileNotFoundError(f"No file in workspace: {path}")
        text = target.read_text(encoding="utf-8", errors="replace")
        if limit and len(text) > limit:
            return text[:limit] + f"\n... [{len(text) - limit} more chars]"
        return text

    def exists(self, path: str) -> bool:
        try:
            return self.resolve(path).is_file()
        except ValueError:
            return False

    def list(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for item in sorted(self.root.rglob("*")):
            if item.is_file():
                rows.append(
                    {
                        "path": str(item.relative_to(self.root)),
                        "bytes": item.stat().st_size,
                    }
                )
        return rows

    def grep(self, pattern: str, max_hits: int = 60) -> list[str]:
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Bad pattern: {exc}") from exc
        hits: list[str] = []
        for item in sorted(self.root.rglob("*")):
            if not item.is_file():
                continue
            rel = str(item.relative_to(self.root))
            try:
                lines = item.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
            except OSError:
                continue
            for number, line in enumerate(lines, start=1):
                if regex.search(line):
                    hits.append(f"{rel}:{number}: {line.strip()[:240]}")
                    if len(hits) >= max_hits:
                        return hits
        return hits

    def save_response(self, label: str, body: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip("-")[:80] or "resp"
        stamp = datetime.now(timezone.utc).strftime("%H%M%S%f")
        return self.write(f"http/{stamp}-{safe}.txt", body)

    def record(self, entry: dict[str, Any]) -> None:
        line = json.dumps({"at": self._now(), **entry}, default=str)
        self.write("transcript.jsonl", line + "\n", append=True)
