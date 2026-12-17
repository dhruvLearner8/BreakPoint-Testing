"""Breakpoint's own planner + worker engine.

Design notes are in ENGINE.md. Clean-room Python, standard library only.
"""

from __future__ import annotations

import threading
from typing import Any


class Usage:
    """Thread-safe token counter shared by the planner and workers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.input_tokens = 0
        self.output_tokens = 0

    def add(self, reply: Any) -> None:
        with self._lock:
            self.input_tokens += int(getattr(reply, "input_tokens", 0) or 0)
            self.output_tokens += int(getattr(reply, "output_tokens", 0) or 0)

    @property
    def total(self) -> int:
        with self._lock:
            return self.input_tokens + self.output_tokens

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "input": self.input_tokens,
                "output": self.output_tokens,
                "total": self.input_tokens + self.output_tokens,
            }
