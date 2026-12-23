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
from sdg.model import Control, SecurityEnvironment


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
    """Return a new environment with one change event applied."""
    out = env.clone()
    kind, sep, target = event.target.partition(":")
    if kind != "control" or not sep or not target:
        raise ReplayError(f"event {event.id}: unsupported target {event.target!r} (v0: control:<id>)")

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
    return out


def replay(baseline: SecurityEnvironment, events: list[ChangeEvent]) -> list[Version]:
    """Baseline version first, then one version per event, each evaluated."""
    env = baseline.clone()
    versions = [Version(index=0, event=None, env=env, violations=evaluate(env))]
    for event in events:
        env = apply_event(env, event)
        versions.append(Version(index=len(versions), event=event, env=env, violations=evaluate(env)))
    return versions