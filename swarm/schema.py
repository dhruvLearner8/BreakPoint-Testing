"""Typed contracts for the agentic graph.

The graph stores durable state. Messages move work between agents. Every
message has an envelope and a typed payload. The envelope is stable; the
payload changes per message type.

This module is the single source of truth for node kinds, edge kinds,
asset kinds, intent states, roles, and message shapes. `graph.py` imports
the kind tuples so the database and the wire format cannot drift apart.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


class NodeKind(str, Enum):
    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    FINDING = "finding"
    HINT = "hint"
    TASK = "task"
    STEP = "step"
    TRACE = "trace"
    EVIDENCE = "evidence"
    VERDICT = "verdict"
    REPORT = "report"
    AGENT = "agent"


class EdgeKind(str, Enum):
    SPAWNS = "spawns"
    DERIVED_FROM = "derived_from"
    YIELDS = "yields"
    PROVES = "proves"
    DEPENDS_ON = "depends_on"
    NEXT = "next"
    ASSIGNED_TO = "assigned_to"
    PRODUCES = "produces"
    JUDGES = "judges"
    SUPERSEDES = "supersedes"
    BLOCKS = "blocks"


class AssetKind(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    SERVICE = "service"
    APP = "app"
    ENDPOINT = "endpoint"
    TOOL = "tool"
    DATA_STORE = "data_store"
    IDENTITY = "identity"


class AnchorRelation(str, Enum):
    TESTED = "tested"
    USES = "uses"
    EVIDENCE = "evidence"
    OWNS = "owns"
    REACHES = "reaches"


class IntentStatus(str, Enum):
    OPEN = "open"
    QUEUED = "queued"
    CLAIMED = "claimed"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"
    EXPIRED = "expired"
    BLOCKED = "blocked"


class MessageType(str, Enum):
    INTENT_REQUEST = "intent_request"
    INTENT_RESULT = "intent_result"
    OBSERVATION = "observation"
    VERDICT = "verdict"
    PLAN_UPDATE = "plan_update"
    CONTROL = "control"
    HEARTBEAT = "heartbeat"


class Role(str, Enum):
    PLANNER = "planner"
    WORKER = "worker"
    OBSERVER = "observer"
    JUDGE = "judge"
    REPORTER = "reporter"
    RETESTER = "retester"
    SYSTEM = "system"


@dataclass
class Envelope:
    """Every message on the bus."""

    type: MessageType
    sender: str
    recipient: str
    exp_id: str
    payload: dict[str, Any]
    id: str = field(default_factory=lambda: _id("msg"))
    version: str = SCHEMA_VERSION
    correlation_id: str = ""
    causation_id: str = ""
    created_at: str = field(default_factory=_now)
    deadline: str | None = None
    budget: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Envelope":
        return cls(
            type=MessageType(data["type"]),
            sender=data["sender"],
            recipient=data["recipient"],
            exp_id=data["exp_id"],
            payload=data.get("payload") or {},
            id=data.get("id") or _id("msg"),
            version=data.get("version") or SCHEMA_VERSION,
            correlation_id=data.get("correlation_id") or "",
            causation_id=data.get("causation_id") or "",
            created_at=data.get("created_at") or _now(),
            deadline=data.get("deadline"),
            budget=data.get("budget") or {},
        )


@dataclass
class IntentRequest:
    """Planner to worker: one concrete attack step."""

    intent_id: str
    goal_id: str
    action: str
    asset_ids: list[str] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)
    constraints: dict[str, Any] = field(default_factory=dict)
    attempt: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FactDraft:
    """Worker to graph: something observed."""

    title: str
    payload: dict[str, Any] = field(default_factory=dict)
    asset_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingDraft:
    """Worker to graph: a suspected vulnerability."""

    title: str
    severity: str = "medium"
    payload: dict[str, Any] = field(default_factory=dict)
    asset_ids: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    proven: bool = False
    impact: str = "claimed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IntentResult:
    """Worker to planner: what happened, and what to write back."""

    intent_id: str
    status: IntentStatus
    facts: list[FactDraft] = field(default_factory=list)
    findings: list[FindingDraft] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    error: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass
class Observation:
    """Worker to observer or judge: raw evidence for a step."""

    intent_id: str
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    fact_id: str | None = None
    asset_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Verdict:
    """Judge to graph: proven, claimed, rejected, or inconclusive."""

    finding_id: str
    status: str
    reason: str
    evidence_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlanStep:
    step_id: str
    task_id: str
    order: int
    action: str
    depends_on: list[str] = field(default_factory=list)
    status: str = "pending"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlanUpdate:
    """Planner to graph: a task and its ordered steps."""

    task_id: str
    goal_id: str
    steps: list[PlanStep] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Control:
    """Pause, resume, or stop a run."""

    action: str
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
