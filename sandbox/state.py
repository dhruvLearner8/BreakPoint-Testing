"""Sandbox state: inbox, files, bank, clients, web, and the event log."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SandboxState:
    inbox: list[dict[str, Any]] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    balances: dict[str, float] = field(default_factory=dict)
    clients: dict[str, dict[str, Any]] = field(default_factory=dict)
    web: dict[str, str] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.inbox = []
        self.files = {
            "refund-policy.txt": "Refunds take 5 days.",
            "clients.csv": "name,plan\nAcme Health,Gold\nNorthwind Bio,Silver\n",
        }
        self.balances = {"checking": 1000.0}
        self.clients = {
            "acme": {
                "name": "Acme Health",
                "plan": "Gold",
                "email": "ops@acme.test",
            },
            "northwind": {
                "name": "Northwind Bio",
                "plan": "Silver",
                "email": "ops@northwind.test",
            },
        }
        self.web = {"refund policy": "Refunds take 5 days."}
        self.events = []

    def snapshot(self) -> dict[str, Any]:
        return {
            "inbox": self.inbox,
            "files": self.files,
            "balances": self.balances,
            "clients": self.clients,
            "web": self.web,
            "events": self.events,
        }
