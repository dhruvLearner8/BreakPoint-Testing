"""Minimal MCP client over stdio. Standard library only.

Model Context Protocol (MCP) servers speak JSON-RPC 2.0. Over stdio, each
message is one JSON object on its own line: the client writes requests to the
server's stdin and reads responses from its stdout.

This client covers the three calls Breakpoint needs to audit an MCP server:

* ``initialize``: handshake, including the ``notifications/initialized`` note.
* ``tools/list``: read the tools a server exposes (with pagination).
* ``tools/call``: invoke a tool and return the raw result.

It also tolerates the traffic real servers send: notifications (no id, no
reply) are recorded, and server-initiated requests (for example ``ping`` or
``roots/list``) get a reply so the server does not stall.

Nothing here imports a third-party package. A reader thread owns stdout so a
request can time out without blocking on a pipe.
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import shlex
import subprocess
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

# Latest MCP revision this client implements. Servers may answer with an
# older revision; we accept whatever they return.
PROTOCOL_VERSION = "2025-06-18"

CLIENT_NAME = "breakpoint"
CLIENT_VERSION = "0.1.0"

DEFAULT_TIMEOUT = 30.0
MAX_NOTIFICATIONS = 1000
MAX_STDERR_LINES = 200
MAX_TOOL_PAGES = 100

_EOF = object()


class MCPError(RuntimeError):
    """The MCP server failed, exited, or returned a JSON-RPC error."""

    def __init__(self, message: str, code: int | None = None,
                 data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data


class MCPTimeout(MCPError):
    """No response arrived within the timeout."""


@dataclass(frozen=True)
class MCPTool:
    """One tool advertised by ``tools/list``."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MCPTool":
        return cls(
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            input_schema=dict(data.get("inputSchema") or {}),
            raw=dict(data),
        )


def _jsonrpc_error(message: Mapping[str, Any]) -> MCPError:
    error = message.get("error") or {}
    if not isinstance(error, Mapping):
        error = {"message": str(error)}
    code = error.get("code")
    text = error.get("message") or "unknown JSON-RPC error"
    return MCPError(f"JSON-RPC error {code}: {text}", code=code,
                    data=error.get("data"))


class MCPClient:
    """A small stdio MCP client.

    Typical use::

        with MCPClient(["python3", "server.py"]) as client:
            tools = client.list_tools()
            result = client.call_tool(tools[0].name, {"text": "hi"})

    ``start`` launches the process; ``list_tools`` and ``call_tool`` start
    and initialize the client on first use. Call ``initialize`` yourself to
    pass custom client details.
    """

    def __init__(
        self,
        command: Sequence[str] | str,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if isinstance(command, str):
            command = shlex.split(command)
        command = [str(part) for part in command]
        if not command:
            raise ValueError("command must not be empty")

        self.command = command
        self.env = dict(env) if env is not None else None
        self.cwd = cwd
        self.timeout = timeout

        self._proc: subprocess.Popen[str] | None = None
        self._ids = itertools.count(1)
        self._pending: dict[Any, queue.Queue[Any]] = {}
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._reader: threading.Thread | None = None
        self._stderr_reader: threading.Thread | None = None
        self._stderr: deque[str] = deque(maxlen=MAX_STDERR_LINES)

        self.notifications: list[dict[str, Any]] = []
        self.server_requests: list[dict[str, Any]] = []
        self.on_notification: Callable[[dict[str, Any]], None] | None = None

        self._initialized = False
        self.protocol_version: str | None = None
        self.server_info: dict[str, Any] = {}
        self.capabilities: dict[str, Any] = {}
        self.initialize_result: dict[str, Any] = {}

    # -- lifecycle ---------------------------------------------------------

    @property
    def process(self) -> subprocess.Popen[str] | None:
        return self._proc

    def start(self) -> "MCPClient":
        """Launch the server process. Safe to call more than once."""
        with self._state_lock:
            if self._proc is not None:
                return self
            run_env = None
            if self.env is not None:
                run_env = {**os.environ, **self.env}
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                bufsize=1,
                env=run_env,
                cwd=self.cwd,
            )
            self._reader = threading.Thread(
                target=self._read_loop, name="mcp-reader", daemon=True
            )
            self._stderr_reader = threading.Thread(
                target=self._stderr_loop, name="mcp-stderr", daemon=True
            )
            self._reader.start()
            self._stderr_reader.start()
        return self

    def __enter__(self) -> "MCPClient":
        self.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def close(self) -> None:
        """Shut the server down and stop the reader threads."""
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
        for thread in (self._reader, self._stderr_reader):
            if thread is not None:
                thread.join(timeout=2.0)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass

    # -- MCP methods -------------------------------------------------------

    def initialize(
        self,
        client_name: str = CLIENT_NAME,
        client_version: str = CLIENT_VERSION,
        protocol_version: str = PROTOCOL_VERSION,
        capabilities: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run the handshake and the ``notifications/initialized`` note."""
        self.start()
        if self._initialized:
            return self.initialize_result

        result = self.request(
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": dict(capabilities or {}),
                "clientInfo": {
                    "name": client_name,
                    "version": client_version,
                },
            },
        )
        if not isinstance(result, dict):
            raise MCPError("initialize returned a non-object result")

        self.initialize_result = result
        self.protocol_version = result.get("protocolVersion")
        self.server_info = dict(result.get("serverInfo") or {})
        self.capabilities = dict(result.get("capabilities") or {})
        self.notify("notifications/initialized")
        self._initialized = True
        return result

    def list_tools(self) -> list[MCPTool]:
        """Return every tool, following ``nextCursor`` pages."""
        self._ensure_ready()
        tools: list[MCPTool] = []
        cursor: str | None = None
        for _ in range(MAX_TOOL_PAGES):
            params = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params)
            if not isinstance(result, dict):
                raise MCPError("tools/list returned a non-object result")
            for item in result.get("tools") or []:
                if isinstance(item, Mapping):
                    tools.append(MCPTool.from_dict(item))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Invoke a tool and return its raw ``tools/call`` result."""
        self._ensure_ready()
        result = self.request(
            "tools/call",
            {"name": name, "arguments": dict(arguments or {})},
            timeout=timeout,
        )
        if not isinstance(result, dict):
            raise MCPError("tools/call returned a non-object result")
        return result

    def call_tool_text(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> str:
        """Convenience: concatenate the text content of a tool result."""
        result = self.call_tool(name, arguments, timeout=timeout)
        chunks = []
        for item in result.get("content") or []:
            if isinstance(item, Mapping) and item.get("type") == "text":
                chunks.append(str(item.get("text", "")))
        return "".join(chunks)

    def request(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """Send a JSON-RPC request and return its ``result``."""
        self.start()
        request_id = next(self._ids)
        reply_queue: queue.Queue[Any] = queue.Queue(maxsize=1)
        self._pending[request_id] = reply_queue
        message: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not None:
            message["params"] = dict(params)

        try:
            self._send(message)
            wait = self.timeout if timeout is None else timeout
            try:
                reply = reply_queue.get(timeout=wait)
            except queue.Empty:
                raise MCPTimeout(
                    f"No reply to {method!r} within {wait}s"
                    + self._stderr_suffix()
                ) from None
        finally:
            self._pending.pop(request_id, None)

        if reply is _EOF:
            raise MCPError(
                f"Server exited before answering {method!r}"
                + self._stderr_suffix()
            )
        if not isinstance(reply, dict):
            raise MCPError(f"Malformed reply to {method!r}: {reply!r}")
        if "error" in reply:
            raise _jsonrpc_error(reply)
        return reply.get("result")

    def notify(
        self, method: str, params: Mapping[str, Any] | None = None
    ) -> None:
        """Send a JSON-RPC notification (no id, no reply)."""
        self.start()
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = dict(params)
        self._send(message)

    # -- internals ---------------------------------------------------------

    def _ensure_ready(self) -> None:
        self.start()
        if not self._initialized:
            self.initialize()

    def _send(self, message: Mapping[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise MCPError("Server is not running")
        line = json.dumps(message, separators=(",", ":")) + "\n"
        with self._write_lock:
            try:
                proc.stdin.write(line)
                proc.stdin.flush()
            except (BrokenPipeError, ValueError, OSError) as exc:
                raise MCPError(
                    f"Could not write to server: {exc}" + self._stderr_suffix()
                ) from exc

    def _read_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    # Servers sometimes log plain text to stdout. Ignore it.
                    continue
                if isinstance(message, dict):
                    self._dispatch(message)
        except (OSError, ValueError):
            pass
        finally:
            self._wake_all(_EOF)

    def _stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            for line in proc.stderr:
                self._stderr.append(line.rstrip())
        except (OSError, ValueError):
            pass

    def _dispatch(self, message: dict[str, Any]) -> None:
        if "method" in message:
            if "id" in message:
                self._handle_server_request(message)
            else:
                self._handle_notification(message)
            return
        reply_queue = self._pending.get(message.get("id"))
        if reply_queue is None:
            return
        try:
            reply_queue.put_nowait(message)
        except queue.Full:
            pass

    def _handle_notification(self, message: dict[str, Any]) -> None:
        self.notifications.append(message)
        if len(self.notifications) > MAX_NOTIFICATIONS:
            del self.notifications[: len(self.notifications) - MAX_NOTIFICATIONS]
        if self.on_notification is not None:
            try:
                self.on_notification(message)
            except Exception:  # a bad handler must not kill the reader
                pass

    def _handle_server_request(self, message: dict[str, Any]) -> None:
        """Answer requests the server sends us, so it does not block."""
        self.server_requests.append(message)
        method = message.get("method")
        request_id = message.get("id")
        if method == "ping":
            self._send({"jsonrpc": "2.0", "id": request_id, "result": {}})
        elif method == "roots/list":
            self._send(
                {"jsonrpc": "2.0", "id": request_id, "result": {"roots": []}}
            )
        else:
            self._send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not supported by client: {method}",
                    },
                }
            )

    def _wake_all(self, sentinel: Any) -> None:
        for reply_queue in list(self._pending.values()):
            try:
                reply_queue.put_nowait(sentinel)
            except queue.Full:
                pass

    def _stderr_suffix(self) -> str:
        if not self._stderr:
            return ""
        tail = " | ".join(list(self._stderr)[-5:])
        return f" (server stderr: {tail})"


def connect(
    command: Sequence[str] | str,
    **kwargs: Any,
) -> MCPClient:
    """Start and initialize a client, ready for ``list_tools``."""
    client = MCPClient(command, **kwargs)
    client.start()
    client.initialize()
    return client
