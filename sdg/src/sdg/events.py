"""Change events: normalized administrative changes, the drift input.

v0 ships one adapter: JSONL files with one event per line. New sources
(Entra audit logs, Group Policy reports, firewall config diffs) are adapter
modules that yield ChangeEvent objects; replay and genealogy stay
source-agnostic. Ordering contract: events are sorted by (ts, id), so an
adapter may emit them in any order.

Targets come in three kinds (adr/0004): "control:<id>", "principal:<id>",
and "edge:<id>". A fourth kind, "audit:<id>", is the passthrough used by
source adapters (adr/0005): it records an administrative change on the
timeline without touching anything the evaluator reads. Event shape:

    {"id": "ch-001", "ts": "2026-11-02T10:00:00Z", "actor": "admin-a",
     "source": "entra-audit", "target": "control:ca-mfa",
     "operation": "update", "state_after": {...}, "state_before": {...},
     "note": "temporary MFA exception"}

Operations and state_after shapes per target kind:

- control: create / update / delete. create carries
  state_after = {"class": ..., "kind": ..., "state": {...}}; update carries
  the new full state; delete removes the control and must not leave edges
  requiring it.
- principal: add_group / remove_group (state_after = {"group": "<name>"}) /
  update (state_after = {"groups": [...]} replaces the full membership list).
- edge: create (state_after = {"from": ..., "to": ..., "via": ...,
  "requires": [...], "workload": ...}; the event target supplies the edge id)
  / delete.
- audit: record (state_after = the recorded payload: activity, category,
  initiator, targets). Replay applies it as a no-op; reverts are no-ops.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TARGET_KINDS = ("control", "principal", "edge", "audit")
TARGET_OPERATIONS = {
    "control": ("create", "update", "delete"),
    "principal": ("add_group", "remove_group", "update"),
    "edge": ("create", "delete"),
    "audit": ("record",),
}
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

    @property
    def target_kind(self) -> str:
        return self.target.split(":", 1)[0]

    @property
    def target_id(self) -> str:
        return self.target.split(":", 1)[1]

    @classmethod
    def from_dict(cls, data: dict[str, Any], path: str, lineno: int) -> ChangeEvent:
        where = f"{path}:{lineno}"
        for key in REQUIRED_FIELDS:
            value = data.get(key)
            if not isinstance(value, str) or not value:
                raise EventError(f"{where}: required field {key!r} missing")
        target = data["target"]
        kind, sep, name = target.partition(":")
        if kind not in TARGET_KINDS or not sep or not name:
            raise EventError(
                f"{where}: target must be '<kind>:<id>' with kind in {list(TARGET_KINDS)}, "
                f"got {target!r}"
            )
        operation = data["operation"]
        allowed = TARGET_OPERATIONS[kind]
        if operation not in allowed:
            raise EventError(
                f"{where}: operation {operation!r} not valid for target kind {kind!r}; "
                f"expected one of {list(allowed)}"
            )
        state_after = data.get("state_after")
        _validate_state_after(where, kind, operation, state_after)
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


def _validate_state_after(where: str, kind: str, operation: str, state_after: Any) -> None:
    if operation == "delete":
        return
    if not isinstance(state_after, dict):
        raise EventError(f"{where}: {operation} events require an object 'state_after'")
    if kind == "principal":
        if operation in ("add_group", "remove_group"):
            group = state_after.get("group")
            if not isinstance(group, str) or not group:
                raise EventError(f"{where}: {operation} requires state_after.group (string)")
        else:  # update
            groups = state_after.get("groups")
            if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
                raise EventError(f"{where}: principal update requires state_after.groups (list of strings)")
    elif kind == "edge" and operation == "create":
        for key in ("from", "to", "via"):
            value = state_after.get(key)
            if not isinstance(value, str) or not value:
                raise EventError(f"{where}: edge create requires state_after.{key} (string)")
        requires = state_after.get("requires", [])
        if not isinstance(requires, list) or not all(isinstance(c, str) for c in requires):
            raise EventError(f"{where}: edge create 'requires' must be a list of control ids")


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