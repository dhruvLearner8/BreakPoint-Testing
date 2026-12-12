"""Tests for the .env loader."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.llm import load_dotenv  # noqa: E402


class DotenvTests(unittest.TestCase):
    def test_loads_values_and_skips_comments(self) -> None:
        key = "BP_TEST_DOTENV"
        os.environ.pop(key, None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / ".env"
                path.write_text(
                    f"# comment\n{key}=test-value\n", encoding="utf-8"
                )
                load_dotenv(path)
            self.assertEqual(os.environ[key], "test-value")
        finally:
            os.environ.pop(key, None)

    def test_real_env_wins(self) -> None:
        key = "BP_TEST_DOTENV_WINS"
        os.environ[key] = "real"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / ".env"
                path.write_text(f"{key}=file\n", encoding="utf-8")
                load_dotenv(path)
            self.assertEqual(os.environ[key], "real")
        finally:
            os.environ.pop(key, None)


if __name__ == "__main__":
    unittest.main()
