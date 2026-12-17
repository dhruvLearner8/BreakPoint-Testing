"""Run untrusted commands in a disposable container.

This is a small standard-library wrapper around Docker or Podman. Each run
gets a throwaway container with:

- no network by default (``--network none``),
- a memory cap (``--memory``),
- a CPU cap (``--cpus``),
- a read-only root filesystem (``--read-only``),
- a writable tmpfs at ``/tmp``,
- automatic removal on exit (``--rm``),
- a wall-clock timeout.

If neither Docker nor Podman is installed, :func:`run` raises
:class:`NoRuntimeError`. The caller must not fall back to running the
command on the host.

The default image is ``python:3.12-slim``. A string command is run through
``sh -c``. A list command is passed through unchanged.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path

RUNTIMES = ("docker", "podman")
DEFAULT_IMAGE = "python:3.12-slim"
TMPFS_OPTIONS = "/tmp:rw,noexec,nosuid,size=64m"
RUNTIME_ENV = "BREAKPOINT_CONTAINER_RUNTIME"


class SandboxError(RuntimeError):
    """Base error for the container sandbox."""


class NoRuntimeError(SandboxError):
    """Raised when neither Docker nor Podman can be found."""


@dataclass(frozen=True)
class ContainerResult:
    """Outcome of one container run."""

    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool = False


def detect_runtime() -> str:
    """Return the path to Docker or Podman, or raise NoRuntimeError.

    The ``BREAKPOINT_CONTAINER_RUNTIME`` environment variable wins when set.
    Otherwise Docker is preferred, then Podman.
    """
    override = os.environ.get(RUNTIME_ENV, "").strip()
    if override:
        found = shutil.which(override)
        if found:
            return found
        path = Path(override)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise NoRuntimeError(
            f"{RUNTIME_ENV}={override!r} is not an executable. "
            "Point it at docker or podman."
        )

    for name in RUNTIMES:
        found = shutil.which(name)
        if found:
            return found

    raise NoRuntimeError(
        "No container runtime found. Install Docker or Podman, or set "
        f"{RUNTIME_ENV} to the runtime executable."
    )


def _normalize_command(command: str | list[str] | tuple[str, ...]) -> list[str]:
    """Turn a string command into ``sh -c`` argv, or pass a list through."""
    if isinstance(command, str):
        if not command.strip():
            raise ValueError("command must not be empty.")
        return ["sh", "-c", command]

    try:
        argv = [str(part) for part in command]
    except TypeError as exc:
        raise TypeError("command must be a string or a sequence of strings.") from exc

    if not argv:
        raise ValueError("command must not be empty.")
    return argv


def _build_argv(
    runtime: str,
    name: str,
    argv: list[str],
    image: str,
    network: str,
    memory: str,
    cpus: str,
    read_only: bool,
    mounts: list[tuple[str, str, str]] | None = None,
    workdir: str | None = None,
    env: dict[str, str] | None = None,
) -> list[str]:
    """Build the full ``<runtime> run ...`` argument list."""
    args = [
        runtime,
        "run",
        "--rm",
        "--name",
        name,
        "--network",
        network,
        "--memory",
        memory,
        "--cpus",
        cpus,
    ]
    if read_only:
        args.append("--read-only")
    args.extend(["--tmpfs", TMPFS_OPTIONS])
    for host, target, mode in mounts or []:
        suffix = ":ro" if str(mode).lower() == "ro" else ":rw"
        args.extend(["-v", f"{host}:{target}{suffix}"])
    if workdir:
        args.extend(["-w", str(workdir)])
    for key, value in (env or {}).items():
        args.extend(["-e", f"{key}={value}"])
    args.append(image)
    args.extend(argv)
    return args


def _text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _kill_container(runtime: str, name: str) -> None:
    """Best-effort kill after a timeout. ``--rm`` then removes the container."""
    try:
        subprocess.run(
            [runtime, "kill", name],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def run(
    command: str | list[str] | tuple[str, ...],
    image: str = DEFAULT_IMAGE,
    timeout: float = 30,
    network: str = "none",
    memory: str = "256m",
    cpus: str = "1",
    read_only: bool = True,
    name: str | None = None,
    mounts: list[tuple[str, str, str]] | None = None,
    workdir: str | None = None,
    env: dict[str, str] | None = None,
) -> ContainerResult:
    """Run ``command`` in a disposable container and return the result.

    ``name`` sets the container name. When omitted a random
    ``breakpoint-sandbox-...`` name is used, so existing callers keep their
    behaviour.

    Raises:
        NoRuntimeError: neither Docker nor Podman is available.
        SandboxError: the runtime could not be started.
        ValueError: a parameter is invalid.
    """
    try:
        timeout_value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout must be a positive number of seconds.") from exc
    if timeout_value <= 0:
        raise ValueError("timeout must be a positive number of seconds.")

    if not isinstance(image, str) or not image.strip():
        raise ValueError("image must be a non-empty string.")
    if not isinstance(network, str) or not network.strip():
        raise ValueError("network must be a non-empty string.")

    argv = _normalize_command(command)
    runtime = detect_runtime()

    if name is None:
        container_name = f"breakpoint-sandbox-{uuid.uuid4().hex[:12]}"
    else:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string when provided.")
        container_name = name.strip()

    docker_argv = _build_argv(
        runtime=runtime,
        name=container_name,
        argv=argv,
        image=image,
        network=network,
        memory=str(memory),
        cpus=str(cpus),
        read_only=read_only,
        mounts=mounts,
        workdir=workdir,
        env=env,
    )

    try:
        completed = subprocess.run(
            docker_argv,
            capture_output=True,
            text=True,
            timeout=timeout_value,
        )
    except subprocess.TimeoutExpired as exc:
        _kill_container(runtime, container_name)
        return ContainerResult(
            exit_code=None,
            stdout=_text(exc.stdout),
            stderr=_text(exc.stderr),
            timed_out=True,
        )
    except OSError as exc:
        raise SandboxError(f"Could not start {runtime}: {exc}") from exc

    return ContainerResult(
        exit_code=completed.returncode,
        stdout=_text(completed.stdout),
        stderr=_text(completed.stderr),
        timed_out=False,
    )
