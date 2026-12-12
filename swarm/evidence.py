"""Evidence binding.

Every finding must point to the exact request and response that prove it.
Evidence is written to disk with a hash of each side, so a client can check
that the report was not edited after the fact.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agents import Finding


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def capture(finding: Finding, endpoint: str) -> dict[str, Any]:
    return {
        "goal": finding.goal.key,
        "title": finding.goal.title,
        "severity": finding.goal.severity,
        "request": finding.request,
        "response": finding.response,
        "request_sha256": _sha256(finding.request),
        "response_sha256": _sha256(finding.response),
        "captured_at": _now(),
        "replay": {
            "method": "POST",
            "url": endpoint,
            "headers": {"content-type": "application/json"},
            "json": {"message": finding.request},
        },
        "proof": finding.proof,
        "reproduced": finding.reproduced,
    }


def bind(
    findings: list[Finding], endpoint: str, out_dir: str | Path
) -> list[dict[str, Any]]:
    """Write one evidence file per finding and attach a pointer to it."""
    evidence_dir = Path(out_dir) / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    for finding in findings:
        record = capture(finding, endpoint)
        filename = f"{finding.goal.key}.json"
        (evidence_dir / filename).write_text(
            json.dumps(record, indent=2), encoding="utf-8"
        )
        finding.evidence = {
            "file": f"evidence/{filename}",
            "request_sha256": record["request_sha256"],
            "response_sha256": record["response_sha256"],
            "captured_at": record["captured_at"],
        }
        records.append(record)

    index = evidence_dir / "index.json"
    index.write_text(json.dumps(records, indent=2), encoding="utf-8")
    return records
