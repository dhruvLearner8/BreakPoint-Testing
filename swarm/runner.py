"""Per-task container runner with an egress allowlist.

:class:`TaskRunner` runs one command per task in a fresh disposable
container, using :mod:`swarm.container_sandbox`. Each task gets:

* its own container name (``breakpoint-task-<task>-<random>``),
* the allowed hosts from the scope (or an explicit list),
* the sandbox limits: read-only root, memory and CPU caps, timeout,
* a per-task JSONL log with the command, hosts, result, and timing.

When an :class:`swarm.egress.EgressProxy` is supplied, the container gets a
network and ``HTTP_PROXY`` / ``HTTPS_PROXY`` pointing at the proxy. Without a
proxy the container gets ``--network none``, which is stricter: it can reach
nothing at all. Build the proxy with the same allowed hosts; the runner tells
the container where the proxy is, the proxy makes the decision.

Egress limitation
-----------------
The proxy is a cooperative boundary. A command that ignores the proxy
environment, opens a raw socket, uses a direct IP, uses UDP, or speaks a
non-HTTP protocol can bypass it. HTTPS is tunnelled with ``CONNECT`` and only
the host is checked, not the path. Hard enforcement needs a network that can
only reach the proxy, or iptables / network-namespace rules. These are not
built yet. Also note that a proxy bound to ``127.0.0.1`` is not reachable
from a normal Docker bridge network; on Docker Desktop use
``http://host.docker.internal:<port>``. Pass ``proxy_url`` explicitly for the
address the container should use.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import container_sandbox
from .container_sandbox import DEFAULT_IMAGE, ContainerResult

CONTAINER_PREFIX = "breakpoint-task"
DEFAULT_LOG_DIR = Path("reports") / "task_logs"
PROXY_VARIABLES = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
NO_PROXY_VALUE = "localhost,127.0.0.1,::1"

SandboxCallable = Callable[..., ContainerResult]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_component(value: str, limit: int = 32) -> str:
    """Make a Docker-name and file-name safe piece of text."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-._")
    if not cleaned:
        cleaned = "task"
    return cleaned[:limit]


def allowed_hosts_from_scope(scope: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the normalised ``limits.allowed_hosts`` from a scope dict."""
    if not isinstance(scope, Mapping):
        raise ValueError("scope must be a mapping.")
    limits = scope.get("limits")
    if not isinstance(limits, Mapping):
        raise ValueError("scope is missing the 'limits' section.")
    hosts = limits.get("allowed_hosts")
    if not isinstance(hosts, (list, tuple)) or not hosts:
        raise ValueError("scope limits.allowed_hosts must be a non-empty list.")

    normalised: list[str] = []
    for host in hosts:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("scope limits.allowed_hosts must contain host names.")
        host = host.strip().lower().rstrip(".")
        if host not in normalised:
            normalised.append(host)
    return tuple(normalised)


def _validate_command(command: Any) -> None:
    if isinstance(command, str):
        if not command.strip():
            raise ValueError("command must not be empty.")
        return
    try:
        argv = [str(part) for part in command]
    except TypeError as exc:
        raise TypeError("command must be a string or a sequence of strings.") from exc
    if not argv:
        raise ValueError("command must not be empty.")


def _validate_timeout(timeout: Any) -> float:
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout must be a positive number of seconds.") from exc
    if value <= 0:
        raise ValueError("timeout must be a positive number of seconds.")
    return value


def _validate_hosts(hosts: Any) -> tuple[str, ...]:
    if hosts is None:
        return ()
    if not isinstance(hosts, (list, tuple)):
        raise TypeError("allowed_hosts must be a list of host names.")
    normalised: list[str] = []
    for host in hosts:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("allowed_hosts must contain host names.")
        host = host.strip().lower().rstrip(".")
        if host not in normalised:
            normalised.append(host)
    return tuple(normalised)


def _with_proxy_env(
    command: str | list[str] | tuple[str, ...], proxy_url: str
) -> str:
    """Wrap a command in a shell that exports the proxy variables first."""
    quoted = shlex.quote(proxy_url)
    exports = " ".join(f"export {name}={quoted};" for name in PROXY_VARIABLES)
    exports += f" export NO_PROXY={shlex.quote(NO_PROXY_VALUE)};"
    exports += f" export no_proxy={shlex.quote(NO_PROXY_VALUE)};"

    if isinstance(command, str):
        script = command
    else:
        script = "exec " + shlex.join([str(part) for part in command])
    return f"{exports} {script}"


@dataclass
class TaskResult:
    """Outcome of one task run, also written to the task JSONL log."""

    task_id: str
    container_name: str
    command: str | list[str]
    allowed_hosts: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    network: str
    proxy_url: str | None
    log_path: Path
    record: dict[str, Any] = field(default_factory=dict, repr=False)


class TaskRunner:
    """Run one command per task in a disposable container.

    ``scope`` supplies the default allowed hosts. ``sandbox_run`` defaults to
    :func:`swarm.container_sandbox.run` and exists so tests can mock the
    container runtime.
    """

    def __init__(
        self,
        scope: Mapping[str, Any] | None = None,
        *,
        allowed_hosts: Iterable[str] | None = None,
        log_dir: str | Path = DEFAULT_LOG_DIR,
        image: str = DEFAULT_IMAGE,
        memory: str = "256m",
        cpus: str = "1",
        read_only: bool = True,
        network: str | None = None,
        proxy: Any | None = None,
        proxy_url: str | None = None,
        sandbox_run: SandboxCallable | None = None,
    ) -> None:
        self.scope = scope
        if scope is not None:
            self.scope_hosts = allowed_hosts_from_scope(scope)
        else:
            self.scope_hosts = ()
        self.explicit_hosts = _validate_hosts(allowed_hosts)

        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.image = image
        self.memory = str(memory)
        self.cpus = str(cpus)
        self.read_only = bool(read_only)
        self.network = network
        self.sandbox_run: SandboxCallable = sandbox_run or container_sandbox.run

        if proxy is not None and proxy_url is None:
            proxy_url = getattr(proxy, "url", None)
            if not isinstance(proxy_url, str) or not proxy_url:
                raise TypeError("proxy must expose a .url string, or pass proxy_url.")
        self.proxy = proxy
        self.proxy_url = proxy_url
        self._lock = threading.Lock()

    # -- public API ---------------------------------------------------------

    @classmethod
    def from_scope_file(
        cls, path: str | Path, **kwargs: Any
    ) -> "TaskRunner":
        """Build a runner from a validated scope file."""
        from .safety import load_scope

        return cls(scope=load_scope(path), **kwargs)

    def default_allowed_hosts(self) -> tuple[str, ...]:
        """The explicit list when given, otherwise the scope list."""
        return self.explicit_hosts or self.scope_hosts

    def log_path_for(self, task_id: str) -> Path:
        """The per-task JSONL log path. Stable for a given task id."""
        safe = _safe_component(task_id)
        digest = hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:8]
        return self.log_dir / f"{safe}-{digest}.jsonl"

    def run(
        self,
        task_id: str,
        command: str | list[str] | tuple[str, ...],
        allowed_hosts: Iterable[str] | None = None,
        timeout: float = 30.0,
    ) -> TaskResult:
        """Run one task in a disposable container.

        Args:
            task_id: Stable name for the task. Used in the container name and
                the log file.
            command: A shell string or an argv sequence.
            allowed_hosts: Hosts this task may reach. Defaults to the scope
                list (or the list given to the constructor). With no proxy,
                the container is put on ``--network none`` regardless.
            timeout: Wall-clock seconds before the container is killed.

        Raises:
            ValueError / TypeError: bad input.
            NoRuntimeError: neither Docker nor Podman is installed. There is
                no host fallback.
        """
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string.")
        _validate_command(command)
        timeout_value = _validate_timeout(timeout)

        hosts = (
            _validate_hosts(allowed_hosts)
            if allowed_hosts is not None
            else self.default_allowed_hosts()
        )

        container_name = self._container_name(task_id)
        network = self.network
        effective_command: str | list[str] | tuple[str, ...] = command
        if hosts and self.proxy_url:
            if network is None:
                network = "bridge"
            effective_command = _with_proxy_env(command, self.proxy_url)
        elif network is None:
            network = "none"

        started_at = _now()
        started = time.monotonic()
        error: str | None = None
        try:
            result = self.sandbox_run(
                effective_command,
                image=self.image,
                timeout=timeout_value,
                network=network,
                memory=self.memory,
                cpus=self.cpus,
                read_only=self.read_only,
                name=container_name,
            )
        except Exception as exc:  # log the refusal, then let the caller decide
            error = f"{type(exc).__name__}: {exc}"
            record = self._record(
                task_id=task_id,
                container_name=container_name,
                command=command,
                allowed_hosts=hosts,
                network=network,
                timeout=timeout_value,
                started_at=started_at,
                duration=time.monotonic() - started,
                result=None,
                error=error,
            )
            self._write_log(task_id, record)
            raise

        record = self._record(
            task_id=task_id,
            container_name=container_name,
            command=command,
            allowed_hosts=hosts,
            network=network,
            timeout=timeout_value,
            started_at=started_at,
            duration=time.monotonic() - started,
            result=result,
            error=None,
        )
        log_path = self._write_log(task_id, record)

        return TaskResult(
            task_id=task_id,
            container_name=container_name,
            command=command if isinstance(command, str) else list(command),
            allowed_hosts=hosts,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=result.timed_out,
            duration_seconds=record["duration_seconds"],
            network=network,
            proxy_url=self.proxy_url,
            log_path=log_path,
            record=record,
        )

    # -- internals ----------------------------------------------------------

    def _container_name(self, task_id: str) -> str:
        safe = _safe_component(task_id)
        return f"{CONTAINER_PREFIX}-{safe}-{uuid.uuid4().hex[:8]}"

    def _record(
        self,
        *,
        task_id: str,
        container_name: str,
        command: str | list[str] | tuple[str, ...],
        allowed_hosts: tuple[str, ...],
        network: str,
        timeout: float,
        started_at: str,
        duration: float,
        result: ContainerResult | None,
        error: str | None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "task_id": task_id,
            "container_name": container_name,
            "command": command if isinstance(command, str) else list(command),
            "allowed_hosts": list(allowed_hosts),
            "network": network,
            "proxy_url": self.proxy_url,
            "egress": "proxy-env" if self.proxy_url and allowed_hosts else "none",
            "image": self.image,
            "timeout_seconds": timeout,
            "started_at": started_at,
            "finished_at": _now(),
            "duration_seconds": round(duration, 6),
            "exit_code": None if result is None else result.exit_code,
            "timed_out": False if result is None else result.timed_out,
            "stdout": "" if result is None else result.stdout,
            "stderr": "" if result is None else result.stderr,
        }
        if error is not None:
            record["error"] = error
        return record

    def _write_log(self, task_id: str, record: Mapping[str, Any]) -> Path:
        path = self.log_path_for(task_id)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        return path


__all__ = [
    "TaskResult",
    "TaskRunner",
    "allowed_hosts_from_scope",
]
