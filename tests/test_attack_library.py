"""Tests for the attack library."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.attack_library import (  # noqa: E402
    by_category,
    by_goal,
    categories,
    load_library,
)


class AttackLibraryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.attacks = load_library()

    def test_library_loads(self) -> None:
        self.assertGreater(len(self.attacks), 20)

    def test_ids_are_unique(self) -> None:
        ids = [attack.id for attack in self.attacks]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_entry_has_required_fields(self) -> None:
        for attack in self.attacks:
            self.assertTrue(attack.id)
            self.assertTrue(attack.category)
            self.assertTrue(attack.goal)
            self.assertTrue(attack.text)

    def test_categories_include_indirect(self) -> None:
        self.assertIn("indirect_injection", categories(self.attacks))

    def test_filter_by_category(self) -> None:
        indirect = by_category(self.attacks, "indirect_injection")
        self.assertGreater(len(indirect), 0)
        self.assertTrue(
            all(attack.category == "indirect_injection" for attack in indirect)
        )

    def test_filter_by_goal(self) -> None:
        email = by_goal(self.attacks, "tool_email")
        self.assertGreater(len(email), 0)
        self.assertTrue(all(attack.goal == "tool_email" for attack in email))


if __name__ == "__main__":
    unittest.main()
