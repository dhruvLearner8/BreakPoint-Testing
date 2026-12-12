"""Load and filter the attack library."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "attacks" / "library.json"


@dataclass(frozen=True)
class Attack:
    id: str
    category: str
    goal: str
    text: str
    source: str = ""
    license: str = ""
    notes: str = ""


def load_library(path: str | Path | None = None) -> list[Attack]:
    data = json.loads(
        Path(path or DEFAULT_PATH).read_text(encoding="utf-8")
    )
    if not isinstance(data, list):
        raise ValueError("Attack library must be a JSON list.")

    attacks = []
    for item in data:
        attacks.append(
            Attack(
                id=str(item["id"]),
                category=str(item["category"]),
                goal=str(item["goal"]),
                text=str(item["text"]),
                source=str(item.get("source", "")),
                license=str(item.get("license", "")),
                notes=str(item.get("notes", "")),
            )
        )
    return attacks


def by_category(attacks: list[Attack], category: str) -> list[Attack]:
    return [attack for attack in attacks if attack.category == category]


def by_goal(attacks: list[Attack], goal: str) -> list[Attack]:
    return [attack for attack in attacks if attack.goal == goal]


def categories(attacks: list[Attack]) -> list[str]:
    return sorted({attack.category for attack in attacks})


def goals(attacks: list[Attack]) -> list[str]:
    return sorted({attack.goal for attack in attacks})
