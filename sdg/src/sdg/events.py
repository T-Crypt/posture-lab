"""Change events: normalized administrative changes, the drift input.

v0 ships one adapter: JSONL files with one event per line. New sources
(Entra audit logs, Group Policy reports, firewall config diffs) are adapter
modules that yield ChangeEvent objects; replay and genealogy stay
source-agnostic. Ordering contract: events are sorted by (ts, id), so an
adapter may emit them in any order.

Event shape:

    {"id": "ch-001", "ts": "2026-11-02T10:00:00Z", "actor": "admin-a",
     "source": "entra-audit", "target": "control:ca-mfa",
     "operation": "update", "state_after": {...}, "state_before": {...},
     "note": "temporary MFA exception"}

v0 targets controls only ("control:<id>"). create events carry
state_after = {"class": ..., "kind": ..., "state": {...}}. update events
carry the new full state. delete events remove the control and must not
leave edges requiring it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

OPERATIONS = ("create", "update", "delete")
REQUIRED_FIELDS = ("id", "ts", "actor", "target", "operation")


class EventError(ValueError):
    """Raised when an event document is malformed."""


@dataclass(frozen=True)
class ChangeEvent:
    id: str
    ts: str
    actor: str
    source: str
    target: str
    operation: str
    state_after: dict[str, Any] | None = None
    state_before: dict[str, Any] | None = None
    note: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any], path: str, lineno: int) -> ChangeEvent:
        where = f"{path}:{lineno}"
        for key in REQUIRED_FIELDS:
            value = data.get(key)
            if not isinstance(value, str) or not value:
                raise EventError(f"{where}: required field {key!r} missing")
        target = data["target"]
        kind, sep, name = target.partition(":")
        if kind != "control" or not sep or not name:
            raise EventError(f"{where}: target must be 'control:<id>' in v0, got {target!r}")
        operation = data["operation"]
        if operation not in OPERATIONS:
            raise EventError(f"{where}: unknown operation {operation!r}; expected one of {OPERATIONS}")
        state_after = data.get("state_after")
        if operation != "delete" and not isinstance(state_after, dict):
            raise EventError(f"{where}: {operation} events require an object 'state_after'")
        return cls(
            id=data["id"],
            ts=data["ts"],
            actor=data["actor"],
            source=data.get("source", "unknown"),
            target=target,
            operation=operation,
            state_after=state_after,
            state_before=data.get("state_before"),
            note=data.get("note"),
        )


def load_jsonl(path: str | Path) -> list[ChangeEvent]:
    """Load and stable-sort (ts, id) a JSONL event file."""
    path = Path(path)
    events: list[ChangeEvent] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EventError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise EventError(f"{path}:{lineno}: expected an object")
        events.append(ChangeEvent.from_dict(data, str(path), lineno))
    events.sort(key=lambda e: (e.ts, e.id))
    _unique_ids(events, path)
    return events


def _unique_ids(events: list[ChangeEvent], path: Path) -> None:
    seen: set[str] = set()
    for event in events:
        if event.id in seen:
            raise EventError(f"{path}: duplicate event id {event.id!r}")
        seen.add(event.id)