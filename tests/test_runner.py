"""Tests for swarm/runner.py. The container runtime is mocked."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.container_sandbox import ContainerResult, NoRuntimeError  # noqa: E402
from swarm.runner import (  # noqa: E402
    TaskResult,
    TaskRunner,
    allowed_hosts_from_scope,
)

SCOPE = {
    "target": {
        "endpoint": "https://api.example.com/chat",
        "verify_url": "https://www.example.com/.well-known/breakpoint.txt",
    },
    "authorization": {"token": "BP-OWNER-EXAMPLE-123456"},
    "limits": {
        "allowed_hosts": [
            "www.example.com",
            "API.Example.com",
            "api.example.com",
        ],
        "max_requests": 10,
        "rate_per_second": 1,
    },
}


class FakeSandbox:
    """Stand-in for container_sandbox.run. Records every call."""

    def __init__(
        self,
        result: ContainerResult | None = None,
        error: Exception | None = None,
    ) -> None:
        self.result = result or ContainerResult(0, "ok\n", "")
        self.error = error
        self.calls: list[tuple[object, dict]] = []

    def __call__(self, command, **kwargs):  # type: ignore[no-untyped-def]
        self.calls.append((command, kwargs))
        if self.error is not None:
            raise self.error
        return self.result


def _read_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


class TaskRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log_dir = Path(self.tmp.name) / "logs"

    def _runner(self, sandbox: FakeSandbox | None = None, **kwargs) -> TaskRunner:
        sandbox = sandbox or FakeSandbox()
        kwargs.setdefault("scope", SCOPE)
        return TaskRunner(
            log_dir=self.log_dir, sandbox_run=sandbox, **kwargs
        )

    def test_uses_scope_hosts_and_sandbox_limits(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(sandbox)
        result = runner.run("task-1", "echo hi", timeout=5)

        self.assertIsInstance(result, TaskResult)
        self.assertEqual(result.allowed_hosts, ("www.example.com", "api.example.com"))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, "ok\n")
        self.assertFalse(result.timed_out)

        self.assertEqual(len(sandbox.calls), 1)
        command, kwargs = sandbox.calls[0]
        self.assertEqual(command, "echo hi")
        self.assertEqual(kwargs["timeout"], 5.0)
        self.assertEqual(kwargs["image"], "python:3.12-slim")
        self.assertEqual(kwargs["memory"], "256m")
        self.assertEqual(kwargs["cpus"], "1")
        self.assertTrue(kwargs["read_only"])
        self.assertEqual(kwargs["network"], "none")
        self.assertTrue(kwargs["name"].startswith("breakpoint-task-task-1-"))

    def test_explicit_hosts_override_scope(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(sandbox)
        result = runner.run("task-2", "true", allowed_hosts=["other.test"])
        self.assertEqual(result.allowed_hosts, ("other.test",))

    def test_empty_explicit_hosts_means_no_network(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(sandbox, proxy_url="http://proxy.test:8788")
        result = runner.run("task-3", "true", allowed_hosts=[])
        self.assertEqual(result.allowed_hosts, ())
        self.assertEqual(sandbox.calls[0][1]["network"], "none")
        self.assertEqual(sandbox.calls[0][0], "true")

    def test_container_names_are_per_task_and_unique(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(sandbox)
        first = runner.run("my task/one", "true")
        second = runner.run("my task/one", "true")

        self.assertTrue(first.container_name.startswith("breakpoint-task-my-task-one-"))
        self.assertNotEqual(first.container_name, second.container_name)
        self.assertEqual(first.container_name, sandbox.calls[0][1]["name"])
        self.assertEqual(second.container_name, sandbox.calls[1][1]["name"])

    def test_proxy_url_wraps_command_and_uses_bridge(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(
            sandbox, proxy_url="http://host.docker.internal:8788"
        )
        result = runner.run("task-4", "curl http://api.example.com")

        command, kwargs = sandbox.calls[0]
        self.assertEqual(kwargs["network"], "bridge")
        self.assertIn("HTTP_PROXY=http://host.docker.internal:8788", command)
        self.assertIn("HTTPS_PROXY=http://host.docker.internal:8788", command)
        self.assertIn("NO_PROXY=localhost,127.0.0.1,::1", command)
        self.assertIn("curl http://api.example.com", command)
        self.assertEqual(result.proxy_url, "http://host.docker.internal:8788")
        self.assertEqual(result.record["egress"], "proxy-env")

    def test_proxy_object_url_is_used(self) -> None:
        class FakeProxy:
            url = "http://host.docker.internal:9000"

        sandbox = FakeSandbox()
        runner = self._runner(sandbox, proxy=FakeProxy())
        runner.run("task-5", "true")
        command = sandbox.calls[0][0]
        self.assertIn("HTTP_PROXY=http://host.docker.internal:9000", command)

    def test_proxy_object_without_url_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            TaskRunner(scope=SCOPE, log_dir=self.log_dir, proxy=object())

    def test_list_command_is_wrapped_safely_for_proxy(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(sandbox, proxy_url="http://proxy.test:8788")
        runner.run("task-6", ["python", "-c", "print(1)"])

        command = sandbox.calls[0][0]
        self.assertIn("exec python -c 'print(1)'", command)

    def test_result_fields_and_jsonl_log(self) -> None:
        sandbox = FakeSandbox(ContainerResult(7, "out", "err"))
        runner = self._runner(sandbox)
        result = runner.run("task-7", ["echo", "hi"], timeout=3)

        self.assertEqual(result.exit_code, 7)
        self.assertEqual(result.stdout, "out")
        self.assertEqual(result.stderr, "err")
        self.assertGreaterEqual(result.duration_seconds, 0)

        log_path = runner.log_path_for("task-7")
        self.assertEqual(result.log_path, log_path)
        records = _read_jsonl(log_path)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["task_id"], "task-7")
        self.assertEqual(record["command"], ["echo", "hi"])
        self.assertEqual(record["allowed_hosts"], ["www.example.com", "api.example.com"])
        self.assertEqual(record["timeout_seconds"], 3.0)
        self.assertEqual(record["exit_code"], 7)
        self.assertFalse(record["timed_out"])
        self.assertEqual(record["network"], "none")
        self.assertIn("started_at", record)
        self.assertIn("finished_at", record)

    def test_timeout_result_is_reported(self) -> None:
        sandbox = FakeSandbox(ContainerResult(None, "partial", "slow", timed_out=True))
        runner = self._runner(sandbox)
        result = runner.run("task-8", "sleep 100", timeout=1)

        self.assertTrue(result.timed_out)
        self.assertIsNone(result.exit_code)
        record = _read_jsonl(result.log_path)[0]
        self.assertTrue(record["timed_out"])
        self.assertIsNone(record["exit_code"])

    def test_missing_runtime_is_logged_and_reraised(self) -> None:
        sandbox = FakeSandbox(error=NoRuntimeError("no docker or podman"))
        runner = self._runner(sandbox)

        with self.assertRaises(NoRuntimeError):
            runner.run("task-9", "true")

        records = _read_jsonl(runner.log_path_for("task-9"))
        self.assertEqual(len(records), 1)
        self.assertIn("NoRuntimeError", records[0]["error"])
        self.assertIn("no docker or podman", records[0]["error"])
        self.assertIsNone(records[0]["exit_code"])

    def test_log_appends_one_line_per_run(self) -> None:
        runner = self._runner(FakeSandbox())
        runner.run("task-10", "true")
        runner.run("task-10", "false")
        records = _read_jsonl(runner.log_path_for("task-10"))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["command"], "true")
        self.assertEqual(records[1]["command"], "false")

    def test_different_task_ids_get_different_logs(self) -> None:
        runner = self._runner(FakeSandbox())
        first = runner.run("a", "true")
        second = runner.run("b", "true")
        self.assertNotEqual(first.log_path, second.log_path)

    def test_custom_limits_are_passed(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(
            sandbox,
            image="alpine:3.20",
            memory="512m",
            cpus="2",
            read_only=False,
            network="custom-net",
        )
        runner.run("task-11", "true")
        kwargs = sandbox.calls[0][1]
        self.assertEqual(kwargs["image"], "alpine:3.20")
        self.assertEqual(kwargs["memory"], "512m")
        self.assertEqual(kwargs["cpus"], "2")
        self.assertFalse(kwargs["read_only"])
        self.assertEqual(kwargs["network"], "custom-net")

    def test_invalid_task_id(self) -> None:
        runner = self._runner()
        for bad in ("", "   ", None, 5):
            with self.subTest(task_id=bad):
                with self.assertRaises(ValueError):
                    runner.run(bad, "true")

    def test_invalid_command(self) -> None:
        runner = self._runner()
        for bad in ("", "   ", []):
            with self.subTest(command=bad):
                with self.assertRaises(ValueError):
                    runner.run("task", bad)
        with self.assertRaises(TypeError):
            runner.run("task", 42)  # type: ignore[arg-type]

    def test_invalid_timeout(self) -> None:
        sandbox = FakeSandbox()
        runner = self._runner(sandbox)
        for bad in (0, -1, "soon", None):
            with self.subTest(timeout=bad):
                with self.assertRaises(ValueError):
                    runner.run("task", "true", timeout=bad)
        self.assertEqual(sandbox.calls, [])

    def test_from_scope_file(self) -> None:
        scope_path = Path(self.tmp.name) / "scope.test.json"
        scope_path.write_text(json.dumps(SCOPE), encoding="utf-8")
        sandbox = FakeSandbox()
        runner = TaskRunner.from_scope_file(
            scope_path, log_dir=self.log_dir, sandbox_run=sandbox
        )
        result = runner.run("task-12", "true")
        self.assertEqual(result.allowed_hosts, ("www.example.com", "api.example.com"))


class ScopeHostTests(unittest.TestCase):
    def test_normalises_and_deduplicates(self) -> None:
        self.assertEqual(
            allowed_hosts_from_scope(
                {"limits": {"allowed_hosts": ["A.Test.", "a.test", "b.test"]}}
            ),
            ("a.test", "b.test"),
        )

    def test_rejects_bad_scopes(self) -> None:
        bad_scopes = [
            None,
            {},
            {"limits": {}},
            {"limits": {"allowed_hosts": []}},
            {"limits": {"allowed_hosts": "a.test"}},
            {"limits": {"allowed_hosts": ["  "]}},
            {"limits": {"allowed_hosts": [123]}},
        ]
        for scope in bad_scopes:
            with self.subTest(scope=scope):
                with self.assertRaises(ValueError):
                    allowed_hosts_from_scope(scope)


if __name__ == "__main__":
    unittest.main()
