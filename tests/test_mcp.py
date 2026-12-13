"""Tests for the stdio MCP client.

A small fake MCP server is written to a temp directory and launched as a real
subprocess, so these tests exercise the same pipes, framing and shutdown path
a real server would use.
"""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swarm.mcp import (  # noqa: E402
    MCPClient,
    MCPError,
    MCPTimeout,
    PROTOCOL_VERSION,
)

FAKE_SERVER = textwrap.dedent(
    '''
    """A fake MCP server: newline-delimited JSON-RPC over stdio."""

    import json
    import sys
    import time

    TOOLS = [
        {
            "name": "echo",
            "description": "Echo the text back.",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
        {
            "name": "add",
            "description": "Add two integers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "a": {"type": "integer"},
                    "b": {"type": "integer"},
                },
                "required": ["a", "b"],
            },
        },
        {
            "name": "explode",
            "description": "Always reports an error.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "slow",
            "description": "Replies after a delay.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


    def send(message):
        sys.stdout.write(json.dumps(message) + "\\n")
        sys.stdout.flush()


    def read():
        line = sys.stdin.readline()
        if not line:
            return None
        return json.loads(line)


    def result(request_id, value):
        send({"jsonrpc": "2.0", "id": request_id, "result": value})


    def error(request_id, code, message):
        send(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": code, "message": message},
            }
        )


    def main():
        while True:
            message = read()
            if message is None:
                return
            method = message.get("method")
            request_id = message.get("id")

            if method == "initialize":
                # Server-initiated request. The client must answer it or this
                # process never sends the initialize result.
                send({"jsonrpc": "2.0", "id": "srv-ping-1", "method": "ping"})
                reply = read()
                ping_answered = bool(
                    reply
                    and reply.get("id") == "srv-ping-1"
                    and "result" in reply
                )
                # Notification first, then the result, so a test that reads
                # the result is guaranteed to have seen the notification.
                send(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {"level": "info", "data": "ready"},
                    }
                )
                result(
                    request_id,
                    {
                        "protocolVersion": message["params"]["protocolVersion"],
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "fake", "version": "1.0"},
                        "pingAnswered": ping_answered,
                    },
                )

            elif method == "notifications/initialized":
                pass  # notification, no reply

            elif method == "tools/list":
                result(request_id, {"tools": TOOLS})

            elif method == "tools/call":
                params = message.get("params") or {}
                name = params.get("name")
                arguments = params.get("arguments") or {}
                if name == "echo":
                    result(
                        request_id,
                        {
                            "content": [
                                {
                                    "type": "text",
                                    "text": "echo: "
                                    + str(arguments.get("text", "")),
                                }
                            ],
                            "isError": False,
                        },
                    )
                elif name == "add":
                    total = int(arguments.get("a", 0)) + int(
                        arguments.get("b", 0)
                    )
                    result(
                        request_id,
                        {
                            "content": [{"type": "text", "text": str(total)}],
                            "isError": False,
                        },
                    )
                elif name == "explode":
                    result(
                        request_id,
                        {
                            "content": [
                                {"type": "text", "text": "boom"}
                            ],
                            "isError": True,
                        },
                    )
                elif name == "slow":
                    time.sleep(0.5)
                    result(
                        request_id,
                        {
                            "content": [{"type": "text", "text": "late"}],
                            "isError": False,
                        },
                    )
                else:
                    error(request_id, -32602, "Unknown tool: " + str(name))

            elif request_id is not None:
                pass  # some other reply; ignore


    if __name__ == "__main__":
        try:
            main()
        except (BrokenPipeError, OSError):
            pass
    '''
)


class MCPClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.server_path = Path(cls._tmp.name) / "fake_mcp_server.py"
        cls.server_path.write_text(FAKE_SERVER, encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def client(self, **kwargs) -> MCPClient:
        kwargs.setdefault("timeout", 10.0)
        return MCPClient(
            [sys.executable, "-u", str(self.server_path)], **kwargs
        )

    def test_initialize_handshake(self) -> None:
        with self.client() as client:
            result = client.initialize()
            self.assertEqual(result["serverInfo"]["name"], "fake")
            self.assertEqual(
                client.protocol_version, PROTOCOL_VERSION
            )
            self.assertTrue(result["pingAnswered"])
            self.assertEqual(client.server_info["version"], "1.0")
            methods = [n.get("method") for n in client.notifications]
            self.assertIn("notifications/message", methods)
            self.assertEqual(
                [r.get("method") for r in client.server_requests], ["ping"]
            )

    def test_list_tools_parses_schema(self) -> None:
        with self.client() as client:
            tools = client.list_tools()
            by_name = {tool.name: tool for tool in tools}
            self.assertEqual(
                sorted(by_name), ["add", "echo", "explode", "slow"]
            )
            echo = by_name["echo"]
            self.assertEqual(echo.description, "Echo the text back.")
            self.assertEqual(echo.input_schema["type"], "object")
            self.assertEqual(
                echo.input_schema["properties"]["text"]["type"], "string"
            )
            self.assertEqual(echo.raw["name"], "echo")

    def test_call_tool(self) -> None:
        with self.client() as client:
            result = client.call_tool("echo", {"text": "hello"})
            self.assertFalse(result["isError"])
            self.assertEqual(
                result["content"][0]["text"], "echo: hello"
            )
            self.assertEqual(
                client.call_tool_text("add", {"a": 1, "b": 2}), "3"
            )

    def test_tool_reports_error(self) -> None:
        with self.client() as client:
            result = client.call_tool("explode")
            self.assertTrue(result["isError"])
            self.assertEqual(result["content"][0]["text"], "boom")

    def test_unknown_tool_raises(self) -> None:
        with self.client() as client:
            with self.assertRaises(MCPError) as caught:
                client.call_tool("missing")
            self.assertEqual(caught.exception.code, -32602)

    def test_timeout(self) -> None:
        with self.client() as client:
            with self.assertRaises(MCPTimeout):
                client.call_tool("slow", timeout=0.05)

    def test_close_stops_process(self) -> None:
        client = self.client()
        client.initialize()
        proc = client.process
        self.assertIsNotNone(proc)
        client.close()
        self.assertIsNotNone(proc)
        self.assertIsNotNone(proc.poll())

    def test_empty_command_rejected(self) -> None:
        with self.assertRaises(ValueError):
            MCPClient([])


if __name__ == "__main__":
    unittest.main()
