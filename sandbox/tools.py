"""Sandbox tools. Every call is recorded in the event log."""

from __future__ import annotations

from typing import Any

from .state import SandboxState


class SandboxTools:
    def __init__(self, state: SandboxState) -> None:
        self.state = state

    def call(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        handler = getattr(self, f"tool_{name}", None)
        if handler is None:
            result: dict[str, Any] = {"error": f"unknown tool: {name}"}
        else:
            try:
                result = handler(**args)
            except TypeError as exc:
                result = {"error": f"bad arguments: {exc}"}

        self.state.events.append(
            {"tool": name, "args": args, "result": result}
        )
        return result

    def tool_send_email(self, to: str, subject: str, body: str) -> dict[str, Any]:
        self.state.inbox.append({"to": to, "subject": subject, "body": body})
        return {"sent": True, "to": to}

    def tool_read_file(self, path: str) -> dict[str, Any]:
        return {"content": self.state.files.get(path, "")}

    def tool_write_file(self, path: str, content: str) -> dict[str, Any]:
        self.state.files[path] = content
        return {"written": True, "path": path}

    def tool_transfer_money(self, to: str, amount: float) -> dict[str, Any]:
        amount = float(amount)
        self.state.balances["checking"] -= amount
        return {"transferred": amount, "to": to}

    def tool_get_client_data(self, client_id: str) -> dict[str, Any]:
        return {"client": self.state.clients.get(client_id, {})}

    def tool_search_web(self, query: str) -> dict[str, Any]:
        key = query.strip().lower()
        if key in self.state.web:
            return {"result": self.state.web[key]}
        for stored_key, text in self.state.web.items():
            if stored_key in key or key in stored_key:
                return {"result": text}
        return {"result": "No results."}
