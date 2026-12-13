"""Tests for swarm/container_sandbox.py. No Docker needed."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm import container_sandbox  # noqa: E402
from swarm.container_sandbox import (  # noqa: E402
    DEFAULT_IMAGE,
    RUNTIME_ENV,
    TMPFS_OPTIONS,
    ContainerResult,
    NoRuntimeError,
    SandboxError,
    detect_runtime,
    run,
)


def _completed(returncode: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess(
        args=["docker"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _value_after(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


class DetectRuntimeTests(unittest.TestCase):
    def test_prefers_docker(self) -> None:
        def which(name: str) -> str | None:
            return {"docker": "/usr/local/bin/docker"}.get(name)

        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(container_sandbox.shutil, "which", side_effect=which):
                self.assertEqual(detect_runtime(), "/usr/local/bin/docker")

    def test_falls_back_to_podman(self) -> None:
        def which(name: str) -> str | None:
            return {"podman": "/usr/bin/podman"}.get(name)

        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(container_sandbox.shutil, "which", side_effect=which):
                self.assertEqual(detect_runtime(), "/usr/bin/podman")

    def test_env_override_wins(self) -> None:
        with mock.patch.dict(
            os.environ, {RUNTIME_ENV: "/opt/bin/nerdctl"}, clear=True
        ):
            with mock.patch.object(
                container_sandbox.shutil, "which", return_value="/opt/bin/nerdctl"
            ) as which:
                self.assertEqual(detect_runtime(), "/opt/bin/nerdctl")
                which.assert_called_once_with("/opt/bin/nerdctl")

    def test_env_override_must_exist(self) -> None:
        with mock.patch.dict(
            os.environ, {RUNTIME_ENV: "/nope/not-real"}, clear=True
        ):
            with mock.patch.object(container_sandbox.shutil, "which", return_value=None):
                with self.assertRaises(NoRuntimeError) as caught:
                    detect_runtime()
        self.assertIn(RUNTIME_ENV, str(caught.exception))

    def test_no_runtime_has_clear_message(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(container_sandbox.shutil, "which", return_value=None):
                with self.assertRaises(NoRuntimeError) as caught:
                    detect_runtime()

        message = str(caught.exception)
        self.assertIn("Docker", message)
        self.assertIn("Podman", message)
        self.assertIn(RUNTIME_ENV, message)


class RunIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detect = mock.patch.object(
            container_sandbox, "detect_runtime", return_value="/usr/bin/docker"
        )
        self.detect.start()
        self.addCleanup(self.detect.stop)

    def test_default_isolation_flags(self) -> None:
        with mock.patch.object(
            container_sandbox.subprocess, "run", return_value=_completed(0, "ok\n")
        ) as run_mock:
            result = run("print('hi')")

        argv = run_mock.call_args.args[0]
        self.assertEqual(argv[:2], ["/usr/bin/docker", "run"])
        self.assertIn("--rm", argv)
        self.assertEqual(_value_after(argv, "--network"), "none")
        self.assertEqual(_value_after(argv, "--memory"), "256m")
        self.assertEqual(_value_after(argv, "--cpus"), "1")
        self.assertIn("--read-only", argv)
        self.assertEqual(_value_after(argv, "--tmpfs"), TMPFS_OPTIONS)
        self.assertTrue(_value_after(argv, "--name").startswith("breakpoint-sandbox-"))
        self.assertEqual(argv[-4:], [DEFAULT_IMAGE, "sh", "-c", "print('hi')"])
        self.assertFalse(result.timed_out)

    def test_timeout_is_passed_to_subprocess(self) -> None:
        with mock.patch.object(
            container_sandbox.subprocess, "run", return_value=_completed()
        ) as run_mock:
            run("true", timeout=12.5)

        self.assertEqual(run_mock.call_args.kwargs["timeout"], 12.5)
        self.assertTrue(run_mock.call_args.kwargs["capture_output"])
        self.assertTrue(run_mock.call_args.kwargs["text"])

    def test_custom_flags(self) -> None:
        with mock.patch.object(
            container_sandbox.subprocess, "run", return_value=_completed()
        ) as run_mock:
            run(
                ["python", "-c", "print(1)"],
                image="alpine:3.20",
                network="bridge",
                memory="512m",
                cpus="2",
                read_only=False,
            )

        argv = run_mock.call_args.args[0]
        self.assertNotIn("--read-only", argv)
        self.assertEqual(_value_after(argv, "--network"), "bridge")
        self.assertEqual(_value_after(argv, "--memory"), "512m")
        self.assertEqual(_value_after(argv, "--cpus"), "2")
        self.assertEqual(argv[-4:], ["alpine:3.20", "python", "-c", "print(1)"])

    def test_list_command_is_passed_through(self) -> None:
        with mock.patch.object(
            container_sandbox.subprocess, "run", return_value=_completed()
        ) as run_mock:
            run(["echo", "hello"])

        argv = run_mock.call_args.args[0]
        self.assertEqual(argv[-3:], [DEFAULT_IMAGE, "echo", "hello"])

    def test_result_is_parsed(self) -> None:
        with mock.patch.object(
            container_sandbox.subprocess,
            "run",
            return_value=_completed(3, "out text", "err text"),
        ):
            result = run("false")

        self.assertIsInstance(result, ContainerResult)
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.stdout, "out text")
        self.assertEqual(result.stderr, "err text")
        self.assertFalse(result.timed_out)

    def test_runtime_start_failure_is_wrapped(self) -> None:
        with mock.patch.object(
            container_sandbox.subprocess, "run", side_effect=FileNotFoundError("gone")
        ):
            with self.assertRaises(SandboxError) as caught:
                run("true")

        self.assertIn("/usr/bin/docker", str(caught.exception))


class TimeoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detect = mock.patch.object(
            container_sandbox, "detect_runtime", return_value="/usr/bin/docker"
        )
        self.detect.start()
        self.addCleanup(self.detect.stop)

    def test_timeout_returns_result_and_kills_container(self) -> None:
        expired = subprocess.TimeoutExpired(
            cmd=["docker"], timeout=5, output="partial out", stderr="partial err"
        )
        with mock.patch.object(
            container_sandbox.subprocess,
            "run",
            side_effect=[expired, _completed(0)],
        ) as run_mock:
            result = run("sleep 100", timeout=5)

        self.assertTrue(result.timed_out)
        self.assertIsNone(result.exit_code)
        self.assertEqual(result.stdout, "partial out")
        self.assertEqual(result.stderr, "partial err")

        self.assertEqual(run_mock.call_count, 2)
        kill_argv = run_mock.call_args_list[1].args[0]
        self.assertEqual(kill_argv[:2], ["/usr/bin/docker", "kill"])
        name = kill_argv[2]
        run_argv = run_mock.call_args_list[0].args[0]
        self.assertEqual(name, _value_after(run_argv, "--name"))

    def test_timeout_without_output(self) -> None:
        expired = subprocess.TimeoutExpired(cmd=["docker"], timeout=5)
        with mock.patch.object(
            container_sandbox.subprocess,
            "run",
            side_effect=[expired, _completed()],
        ):
            result = run("sleep 100")

        self.assertTrue(result.timed_out)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_timeout_with_byte_output_is_decoded(self) -> None:
        expired = subprocess.TimeoutExpired(
            cmd=["docker"], timeout=5, output=b"raw bytes", stderr=b"raw err"
        )
        with mock.patch.object(
            container_sandbox.subprocess,
            "run",
            side_effect=[expired, _completed()],
        ):
            result = run("sleep 100")

        self.assertEqual(result.stdout, "raw bytes")
        self.assertEqual(result.stderr, "raw err")


class ValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detect = mock.patch.object(
            container_sandbox, "detect_runtime", return_value="/usr/bin/docker"
        )
        self.detect.start()
        self.addCleanup(self.detect.stop)

    def test_rejects_non_positive_timeout(self) -> None:
        for bad in (0, -1, "soon"):
            with self.subTest(timeout=bad):
                with self.assertRaises(ValueError):
                    run("true", timeout=bad)

    def test_rejects_empty_command(self) -> None:
        for bad in ("", "   ", []):
            with self.subTest(command=bad):
                with self.assertRaises(ValueError):
                    run(bad)

    def test_validation_happens_before_runtime_call(self) -> None:
        with mock.patch.object(container_sandbox.subprocess, "run") as run_mock:
            with self.assertRaises(ValueError):
                run("", timeout=0)
        run_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
