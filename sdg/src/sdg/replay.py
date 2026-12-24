"""Replay: rebuild the environment at every event, evaluating each version.

Replay is pure and deterministic: events are applied in (ts, id) order to a
deep copy of the baseline, and each version is evaluated with sdg.evaluate.
The same inputs always produce the same version list.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from sdg.evaluate import evaluate
from sdg.events import ChangeEvent
from sdg.model import Control, Edge, SecurityEnvironment


class ReplayError(ValueError):
    """Raised when an event cannot be applied to the environment."""


@dataclass
class Version:
    index: int
    event: ChangeEvent | None  # None for the baseline version
    env: SecurityEnvironment
    violations: list[dict[str, Any]] = field(default_factory=list)

    @property
    def broken(self) -> bool:
        return bool(self.violations)


def apply_event(env: SecurityEnvironment, event: ChangeEvent) -> SecurityEnvironment:
    """Return a new environment with one change event applied.

    Dispatches on target kind (adr/0004): controls, principals (group
    membership), and edges (reachability). The environment is revalidated
    after every event so dangling references fail loudly at the event that
    caused them.
    """
    out = env.clone()
    kind, _, target = event.target.partition(":")
    if kind == "control":
        _apply_control_event(out, event, target)
    elif kind == "principal":
        _apply_principal_event(out, event, target)
    elif kind == "edge":
        _apply_edge_event(out, event, target)
    elif kind == "audit":
        pass  # passthrough: recorded on the timeline, no state change (adr/0005)
    else:  # events.load validates targets; this guards direct API use
        raise ReplayError(f"event {event.id}: unsupported target {event.target!r}")
    out.validate()
    return out


def _apply_control_event(out: SecurityEnvironment, event: ChangeEvent, target: str) -> None:
    if event.operation == "create":
        if out.control(target) is not None:
            raise ReplayError(f"event {event.id}: control {target!r} already exists")
        spec = event.state_after or {}
        for key in ("class", "kind"):
            if not isinstance(spec.get(key), str) or not spec[key]:
                raise ReplayError(f"event {event.id}: create requires state_after.{key}")
        out.controls.append(
            Control(
                id=target,
                control_class=spec["class"],
                kind=spec["kind"],
                state=copy.deepcopy(dict(spec.get("state", {}))),
            )
        )
    elif event.operation == "update":
        control = out.control(target)
        if control is None:
            raise ReplayError(f"event {event.id}: control {target!r} does not exist")
        if not isinstance(event.state_after, dict):
            raise ReplayError(f"event {event.id}: update requires an object state_after")
        control.state = copy.deepcopy(event.state_after)
    elif event.operation == "delete":
        control = out.control(target)
        if control is None:
            raise ReplayError(f"event {event.id}: control {target!r} does not exist")
        out.controls.remove(control)
        dangling = [e.id for e in out.edges if target in e.requires]
        if dangling:
            raise ReplayError(
                f"event {event.id}: deleting {target!r} would leave dangling edges {dangling}"
            )
    else:  # events.load validates operations; this guards direct API use
        raise ReplayError(f"event {event.id}: unknown operation {event.operation!r}")


def _apply_principal_event(out: SecurityEnvironment, event: ChangeEvent, target: str) -> None:
    principal = out.principal(target)
    if principal is None:
        raise ReplayError(f"event {event.id}: principal {target!r} does not exist")
    spec = event.state_after or {}
    if event.operation in ("add_group", "remove_group"):
        group = spec.get("group")
        if not isinstance(group, str) or not group:
            raise ReplayError(f"event {event.id}: {event.operation} requires state_after.group")
        if event.operation == "add_group":
            if group not in principal.groups:
                principal.groups.append(group)
        else:
            principal.groups = [g for g in principal.groups if g != group]
    elif event.operation == "update":
        groups = spec.get("groups")
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            raise ReplayError(f"event {event.id}: principal update requires state_after.groups")
        principal.groups = list(groups)
    else:
        raise ReplayError(f"event {event.id}: unknown operation {event.operation!r}")


def _apply_edge_event(out: SecurityEnvironment, event: ChangeEvent, target: str) -> None:
    if event.operation == "create":
        if out.edge(target) is not None:
            raise ReplayError(f"event {event.id}: edge {target!r} already exists")
        spec = event.state_after or {}
        for key in ("from", "to", "via"):
            if not isinstance(spec.get(key), str) or not spec[key]:
                raise ReplayError(f"event {event.id}: edge create requires state_after.{key}")
        requires = spec.get("requires", [])
        if not isinstance(requires, list) or not all(isinstance(c, str) for c in requires):
            raise ReplayError(f"event {event.id}: edge create requires requires (list of control ids)")
        out.edges.append(
            Edge(
                id=target,
                from_=spec["from"],
                to=spec["to"],
                via=spec["via"],
                requires=list(requires),
                workload=spec.get("workload"),
            )
        )
    elif event.operation == "delete":
        edge = out.edge(target)
        if edge is None:
            raise ReplayError(f"event {event.id}: edge {target!r} does not exist")
        out.edges.remove(edge)
    else:
        raise ReplayError(f"event {event.id}: unknown operation {event.operation!r}")


def replay(baseline: SecurityEnvironment, events: list[ChangeEvent]) -> list[Version]:
    """Baseline version first, then one version per event, each evaluated."""
    env = baseline.clone()
    versions = [Version(index=0, event=None, env=env, violations=evaluate(env))]
    for event in events:
        env = apply_event(env, event)
        versions.append(Version(index=len(versions), event=event, env=env, violations=evaluate(env)))
    return versions