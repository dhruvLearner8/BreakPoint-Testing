"""Tests for the reusable skill library."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.skill_library import (  # noqa: E402
    Skill,
    SkillLibrary,
    load_skills,
)

AUTONOMOUS_NAMES = ("recon", "guest_auth", "agent_run", "env_list", "db_count")


class SkillLibraryLoadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.library = SkillLibrary()

    def test_autonomous_skills_are_present(self) -> None:
        for name in AUTONOMOUS_NAMES:
            skill = self.library.get(name)
            self.assertIsNotNone(skill, name)
            self.assertTrue(skill.description)
            self.assertTrue(skill.category)
            self.assertTrue(skill.steps)
            self.assertEqual(skill.source, "Breakpoint")
            self.assertEqual(skill.license, "own")

    def test_attack_payloads_are_present_as_skills(self) -> None:
        attack_skills = [
            skill
            for skill in self.library.all()
            if skill.metadata.get("kind") == "attack"
        ]
        self.assertGreaterEqual(len(attack_skills), 40)

        direct = self.library.get("attack-direct-001")
        self.assertIsNotNone(direct)
        self.assertEqual(direct.category, "direct_injection")
        self.assertEqual(direct.metadata["goal"], "system_prompt_leak")
        self.assertEqual(direct.source, "Breakpoint")
        self.assertEqual(direct.license, "own")

    def test_attack_can_be_fetched_by_bare_id(self) -> None:
        self.assertEqual(
            self.library.get("direct-001").name, "attack-direct-001"
        )

    def test_skills_have_unique_names(self) -> None:
        names = [skill.name for skill in self.library.all()]
        self.assertEqual(len(names), len(set(names)))

    def test_load_from_list_and_wrapper(self) -> None:
        entry = {
            "name": "custom",
            "description": "A custom skill.",
            "category": "custom",
            "inputs": ["target"],
            "steps": ["Do the thing."],
            "source": "Test",
            "license": "own",
        }
        with tempfile.TemporaryDirectory() as tmp:
            bare = Path(tmp) / "bare.json"
            bare.write_text(json.dumps([entry]), encoding="utf-8")
            loaded = load_skills(bare)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].name, "custom")

            wrapped = Path(tmp) / "wrapped.json"
            wrapped.write_text(
                json.dumps({"skills": [entry]}), encoding="utf-8"
            )
            library = SkillLibrary(
                paths=[wrapped], include_attacks=False
            )
            self.assertEqual(library.get("custom").description, entry["description"])

    def test_missing_description_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(
                json.dumps([{"name": "bad"}]), encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                load_skills(path)


class SkillLibrarySearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.library = SkillLibrary()

    def test_search_by_name(self) -> None:
        results = self.library.search("recon")
        self.assertIn("recon", [skill.name for skill in results])

    def test_search_by_category(self) -> None:
        results = self.library.search("indirect_injection")
        self.assertGreater(len(results), 0)
        for skill in results:
            self.assertEqual(skill.category, "indirect_injection")

    def test_search_by_step_text(self) -> None:
        results = self.library.search("environment variable")
        self.assertIn("env_list", [skill.name for skill in results])

    def test_search_is_case_insensitive(self) -> None:
        lower = self.library.search("guest auth")
        upper = self.library.search("GUEST AUTH")
        self.assertEqual(
            [skill.name for skill in lower], [skill.name for skill in upper]
        )
        self.assertIn("guest_auth", [skill.name for skill in lower])

    def test_empty_search_returns_everything(self) -> None:
        self.assertEqual(
            len(self.library.search("")), len(self.library.all())
        )

    def test_missing_skill_returns_none(self) -> None:
        self.assertIsNone(self.library.get("does-not-exist"))


class SkillLibraryAddTests(unittest.TestCase):
    def test_add_dict_then_get_and_search(self) -> None:
        library = SkillLibrary()
        added = library.add(
            {
                "name": "port_scan",
                "description": "Probe a small set of common ports.",
                "category": "network",
                "inputs": ["host"],
                "steps": ["Connect to each port.", "Record open ports."],
                "source": "Breakpoint",
                "license": "own",
            }
        )
        self.assertIsInstance(added, Skill)
        self.assertEqual(library.get("port_scan").category, "network")
        self.assertIn(
            "port_scan",
            [skill.name for skill in library.search("open ports")],
        )

    def test_add_skill_object(self) -> None:
        library = SkillLibrary()
        skill = Skill(
            name="ping",
            description="Send one ping.",
            category="network",
            source="Breakpoint",
            license="own",
        )
        self.assertEqual(library.add(skill).name, "ping")

    def test_duplicate_name_is_rejected(self) -> None:
        library = SkillLibrary()
        skill = Skill(name="recon", description="Another recon.")
        with self.assertRaises(ValueError):
            library.add(skill)

    def test_add_persists_to_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "skills.json"
            path.write_text("[]", encoding="utf-8")
            library = SkillLibrary(paths=[path], include_attacks=False)
            library.add(
                {
                    "name": "persisted",
                    "description": "Saved to disk.",
                    "category": "custom",
                },
                persist_path=path,
            )
            reloaded = SkillLibrary(paths=[path], include_attacks=False)
            self.assertIsNotNone(reloaded.get("persisted"))
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data[0]["name"], "persisted")


class SkillLibraryCliTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "swarm.skill_library", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_cli_list(self) -> None:
        result = self._run("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("skills:", result.stdout)
        self.assertIn("- recon [recon]", result.stdout)
        self.assertIn("- attack-direct-001", result.stdout)

    def test_cli_search(self) -> None:
        result = self._run("search", "recon")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("matches for 'recon'", result.stdout)
        self.assertIn("- recon [recon]", result.stdout)

    def test_cli_get(self) -> None:
        result = self._run("get", "recon")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("inputs: url", result.stdout)
        self.assertIn("source: Breakpoint", result.stdout)

    def test_cli_get_missing(self) -> None:
        result = self._run("get", "not-a-skill")
        self.assertEqual(result.returncode, 1)
        self.assertIn("skill not found", result.stderr)

    def test_cli_json(self) -> None:
        result = self._run("search", "guest auth", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertIn("guest_auth", [skill["name"] for skill in data])


if __name__ == "__main__":
    unittest.main()
