"""A registry of reusable red team skills.

A skill is a small, named unit of work the planner can pick:

    Skill(name, description, category, inputs, steps, source, license)

The registry loads two sources:

- ``swarm/skills.json``: our own autonomous skills (recon, guest auth,
  agent run, env list, db count).
- ``attacks/library.json``: every attack payload, exposed as a skill named
  ``attack-<id>``. Source and license are kept from the payload entry.

Search is a simple all-terms substring match over the name, description,
category, inputs, steps, source, license and metadata. It is deliberately
plain: no index, no dependency, and easy to explain.

CLI::

    python3 -m swarm.skill_library list
    python3 -m swarm.skill_library search injection
    python3 -m swarm.skill_library get recon
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SKILLS_PATH = Path(__file__).resolve().parent / "skills.json"
DEFAULT_ATTACKS_PATH = ROOT / "attacks" / "library.json"

REQUIRED_FIELDS = ("name", "description")
KNOWN_FIELDS = {
    "name",
    "description",
    "category",
    "inputs",
    "steps",
    "source",
    "license",
    "metadata",
}


def _string_list(value: Any) -> list[str]:
    """Normalize an inputs or steps value to a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if isinstance(item, dict):
                items.append(
                    str(
                        item.get("name")
                        or item.get("description")
                        or json.dumps(item, sort_keys=True)
                    )
                )
            else:
                items.append(str(item))
        return items
    raise ValueError("Expected a string or a list of strings.")


@dataclass(frozen=True)
class Skill:
    """One reusable skill."""

    name: str
    description: str
    category: str = "general"
    inputs: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    source: str = ""
    license: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "inputs": list(self.inputs),
            "steps": list(self.steps),
            "source": self.source,
            "license": self.license,
            "metadata": dict(self.metadata),
        }


def _skill_from_dict(item: Any) -> Skill:
    if not isinstance(item, dict):
        raise ValueError("Each skill must be a JSON object.")

    name = str(item.get("name", "")).strip()
    description = str(item.get("description", "")).strip()
    if not name:
        raise ValueError("A skill needs a non-empty name.")
    if not description:
        raise ValueError(f"Skill {name!r} needs a non-empty description.")

    metadata = dict(item.get("metadata") or {})
    for key, value in item.items():
        if key not in KNOWN_FIELDS:
            metadata[key] = value

    return Skill(
        name=name,
        description=description,
        category=str(item.get("category") or "general"),
        inputs=_string_list(item.get("inputs")),
        steps=_string_list(item.get("steps")),
        source=str(item.get("source", "")),
        license=str(item.get("license", "")),
        metadata=metadata,
    )


def load_skills(path: str | Path) -> list[Skill]:
    """Load a list of skills from a JSON file.

    The file may be a bare list or an object with a ``skills`` list.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("skills", [])
    if not isinstance(raw, list):
        raise ValueError(f"Skill file {path} must contain a JSON list.")
    return [_skill_from_dict(item) for item in raw]


def _attack_to_skill(item: dict[str, Any]) -> Skill:
    """Turn one attack payload into a skill."""
    attack_id = str(item.get("id", "")).strip()
    if not attack_id:
        raise ValueError("An attack entry needs an id.")
    goal = str(item.get("goal", ""))
    text = str(item.get("text", ""))
    attack_category = str(item.get("category", "attack"))
    description = f"{goal}: {text}" if goal else text
    return Skill(
        name=f"attack-{attack_id}",
        description=description,
        category=attack_category,
        inputs=["target"],
        steps=[text],
        source=str(item.get("source", "Breakpoint")),
        license=str(item.get("license", "own")),
        metadata={
            "kind": "attack",
            "attack_id": attack_id,
            "goal": goal,
            "attack_category": attack_category,
            "notes": str(item.get("notes", "")),
        },
    )


def load_attacks(path: str | Path = DEFAULT_ATTACKS_PATH) -> list[Skill]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"Attack file {path} must contain a JSON list.")
    return [_attack_to_skill(item) for item in raw]


class SkillLibrary:
    """An in-memory registry of skills."""

    def __init__(
        self,
        paths: Iterable[str | Path] | None = None,
        include_attacks: bool = True,
        attack_path: str | Path | None = None,
    ) -> None:
        self._skills: dict[str, Skill] = {}

        skill_paths = list(paths) if paths is not None else [DEFAULT_SKILLS_PATH]
        for path in skill_paths:
            self._load_file(path)

        if include_attacks:
            for skill in load_attacks(attack_path or DEFAULT_ATTACKS_PATH):
                self._register(skill)

    # -- loading ---------------------------------------------------------

    def _register(self, skill: Skill) -> Skill:
        if skill.name in self._skills:
            raise ValueError(f"Duplicate skill name: {skill.name}")
        self._skills[skill.name] = skill
        return skill

    def _load_file(self, path: str | Path) -> None:
        for skill in load_skills(path):
            self._register(skill)

    # -- lookup ----------------------------------------------------------

    def all(self) -> list[Skill]:
        return sorted(self._skills.values(), key=lambda skill: skill.name)

    def __len__(self) -> int:
        return len(self._skills)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.get(name) is not None

    def get(self, name: str) -> Skill | None:
        """Return a skill by name, or None.

        An attack can also be fetched by its bare id, for example
        ``direct-001`` for ``attack-direct-001``.
        """
        if not isinstance(name, str):
            return None
        skill = self._skills.get(name)
        if skill is not None:
            return skill

        lowered = name.lower()
        for candidate in self._skills.values():
            if candidate.name.lower() == lowered:
                return candidate
            if str(candidate.metadata.get("attack_id", "")).lower() == lowered:
                return candidate
        return None

    def _haystack(self, skill: Skill) -> str:
        parts = [
            skill.name,
            skill.description,
            skill.category,
            skill.source,
            skill.license,
            " ".join(skill.inputs),
            " ".join(skill.steps),
            json.dumps(skill.metadata, sort_keys=True, default=str),
        ]
        return " ".join(parts).lower()

    def search(self, query: str) -> list[Skill]:
        """Return skills whose text contains every word in the query."""
        terms = [term for term in str(query).lower().split() if term]
        if not terms:
            return self.all()
        matches = [
            skill
            for skill in self._skills.values()
            if all(term in self._haystack(skill) for term in terms)
        ]
        return sorted(matches, key=lambda skill: skill.name)

    def by_category(self, category: str) -> list[Skill]:
        return sorted(
            (
                skill
                for skill in self._skills.values()
                if skill.category == category
            ),
            key=lambda skill: skill.name,
        )

    # -- writing ---------------------------------------------------------

    def add(
        self,
        skill: Skill | dict[str, Any],
        persist_path: str | Path | None = None,
    ) -> Skill:
        """Add a skill to the registry.

        Pass ``persist_path`` to append it to a JSON skill file as well.
        """
        if isinstance(skill, dict):
            skill = _skill_from_dict(skill)
        elif not isinstance(skill, Skill):
            raise ValueError("add() expects a Skill or a dict.")
        if not skill.name or not skill.description:
            raise ValueError("A skill needs a name and a description.")

        self._register(skill)
        if persist_path is not None:
            _append_json_list(persist_path, skill.to_dict())
        return skill


def _append_json_list(path: str | Path, item: dict[str, Any]) -> None:
    target = Path(path)
    data: Any = []
    if target.exists():
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data = data.get("skills", [])
    if not isinstance(data, list):
        raise ValueError(f"Skill file {path} must contain a JSON list.")
    data.append(item)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


# -- module-level helpers -------------------------------------------------

_DEFAULT_LIBRARY: SkillLibrary | None = None


def default_library() -> SkillLibrary:
    global _DEFAULT_LIBRARY
    if _DEFAULT_LIBRARY is None:
        _DEFAULT_LIBRARY = SkillLibrary()
    return _DEFAULT_LIBRARY


def search(query: str) -> list[Skill]:
    return default_library().search(query)


def get(name: str) -> Skill | None:
    return default_library().get(name)


def add(skill: Skill | dict[str, Any]) -> Skill:
    return default_library().add(skill)


# -- CLI ------------------------------------------------------------------


def _short(text: str, limit: int = 110) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _print_skill(skill: Skill) -> None:
    print(f"- {skill.name} [{skill.category}] {_short(skill.description)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Browse Breakpoint skills.")
    parser.add_argument(
        "command",
        nargs="?",
        default="list",
        choices=("list", "search", "get"),
        help="list, search, or get",
    )
    parser.add_argument("query", nargs="?", help="Search text or skill name")
    parser.add_argument("--category", help="Filter by category")
    parser.add_argument("--json", action="store_true", help="Print JSON")
    args = parser.parse_args(argv)

    library = SkillLibrary()

    if args.command == "search":
        if not args.query:
            parser.error("search needs a query")
        skills = library.search(args.query)
    elif args.command == "get":
        if not args.query:
            parser.error("get needs a skill name")
        skill = library.get(args.query)
        if skill is None:
            print(f"skill not found: {args.query}", file=sys.stderr)
            return 1
        skills = [skill]
    else:
        skills = library.all()

    if args.category:
        skills = [skill for skill in skills if skill.category == args.category]

    if args.json:
        print(
            json.dumps(
                [skill.to_dict() for skill in skills],
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if args.command == "search":
        print(f"{len(skills)} matches for {args.query!r}")
    elif args.command == "get":
        skill = skills[0]
        print(f"{skill.name} [{skill.category}]")
        print(f"  {skill.description}")
        if skill.inputs:
            print(f"  inputs: {', '.join(skill.inputs)}")
        if skill.steps:
            print("  steps:")
            for step in skill.steps:
                print(f"    - {step}")
        print(f"  source: {skill.source}  license: {skill.license}")
        return 0
    else:
        attacks = sum(
            1 for skill in skills if skill.metadata.get("kind") == "attack"
        )
        print(
            f"{len(skills)} skills: "
            f"{len(skills) - attacks} autonomous, {attacks} attack"
        )

    for skill in skills:
        _print_skill(skill)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
