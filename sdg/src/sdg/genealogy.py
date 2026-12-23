"""Genealogy: which changes broke the invariant, and what restores it.

Three computations answer three different questions:

- first break: the earliest version whose evaluation is dirty.
- joint causes: minimal subsets of candidate changes that are individually
  benign (each alone on the baseline is clean) but violate together. Found by
  enumerating small subsets of candidates applied to the baseline; the subset
  cap (MAX_JOINT_SIZE) bounds the search, smarter search is roadmap.
- minimal revert set: the smallest set of reverts (each event's target
  control restored to its baseline state) that cleans the first-break
  environment. Inclusion-minimal, found by delta debugging in reverse
  chronological order; alternative minimal sets may exist (roadmap).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from sdg.evaluate import evaluate
from sdg.events import ChangeEvent
from sdg.model import SecurityEnvironment
from sdg.replay import Version, apply_event, replay

MAX_JOINT_SIZE = 3
MAX_JOINT_CANDIDATES = 30


@dataclass
class Blame:
    first_break: dict[str, Any] | None = None
    joint_causes: list[list[dict[str, Any]]] = field(default_factory=list)
    individually_benign: dict[str, int] = field(default_factory=dict)
    minimal_reverts: list[dict[str, Any]] = field(default_factory=list)
    restore: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "first_break": self.first_break,
            "joint_causes": self.joint_causes,
            "individually_benign": dict(self.individually_benign),
            "minimal_reverts": self.minimal_reverts,
            "restore": self.restore,
        }


def find_first_break(versions: list[Version]) -> Version | None:
    for version in versions[1:]:
        if version.broken:
            return version
    return None


def candidates_up_to(versions: list[Version], break_index: int) -> list[ChangeEvent]:
    """Every event from the first one through the first-break event."""
    return [v.event for v in versions[1 : break_index + 1] if v.event is not None]


def _change_summary(versions: list[Version], event: ChangeEvent) -> dict[str, Any]:
    """Event plus the target control's state immediately before the change."""
    state_before: Any = None
    for version in versions:
        if version.event is event:
            if version.index > 0:
                previous = versions[version.index - 1].env.control(event.target.split(":", 1)[1])
                if previous is not None:
                    state_before = copy.deepcopy(previous.state)
            break
    return {
        "id": event.id,
        "ts": event.ts,
        "actor": event.actor,
        "source": event.source,
        "target": event.target,
        "operation": event.operation,
        "note": event.note,
        "state_before": state_before,
        "state_after": copy.deepcopy(event.state_after),
    }


def _apply_all(env: SecurityEnvironment, events: list[ChangeEvent]) -> SecurityEnvironment:
    out = env.clone()
    for event in events:
        out = apply_event(out, event)
    return out


def _revert(env: SecurityEnvironment, event: ChangeEvent, baseline: SecurityEnvironment) -> SecurityEnvironment:
    """Set the event's target control back to its baseline state, or remove it."""
    out = env.clone()
    target = event.target.split(":", 1)[1]
    base_control = baseline.control(target)
    control = out.control(target)
    if base_control is None:
        if control is not None:
            out.controls.remove(control)
        return out
    if control is None:
        out.controls.append(copy.deepcopy(base_control))
    else:
        control.state = copy.deepcopy(base_control.state)
    return out


def revert_all(env: SecurityEnvironment, events: list[ChangeEvent], baseline: SecurityEnvironment) -> SecurityEnvironment:
    out = env.clone()
    for event in events:
        out = _revert(out, event, baseline)
    return out


def joint_causes(baseline: SecurityEnvironment, candidates: list[ChangeEvent]) -> list[list[ChangeEvent]]:
    """Minimal subsets of candidates that violate together on a clean baseline."""
    n = len(candidates)
    max_size = MAX_JOINT_SIZE if n <= MAX_JOINT_CANDIDATES else 2
    violating: list[tuple[int, ...]] = []
    for size in range(1, max_size + 1):
        for combo in combinations(range(n), size):
            if evaluate(_apply_all(baseline, [candidates[i] for i in combo])):
                violating.append(combo)
    sets = {combo: set(combo) for combo in violating}
    minimal = [
        combo
        for combo in violating
        if not any(sets[other] < sets[combo] for other in violating if other != combo)
    ]
    return [[candidates[i] for i in combo] for combo in minimal]


def individually_benign(baseline: SecurityEnvironment, candidates: list[ChangeEvent]) -> dict[str, int]:
    """Violation count for each candidate applied alone to the baseline."""
    result: dict[str, int] = {}
    for event in candidates:
        versions = replay(baseline, [event])
        result[event.id] = len(versions[-1].violations)
    return result


def minimal_revert_set(
    break_env: SecurityEnvironment, candidates: list[ChangeEvent], baseline: SecurityEnvironment
) -> list[ChangeEvent]:
    """Smallest set of reverts that cleans the first-break environment."""
    kept = list(candidates)
    for candidate in list(kept):
        trial = [e for e in kept if e is not candidate]
        if not evaluate(revert_all(break_env, trial, baseline)):
            kept = trial
    return kept


def restore_plan(
    baseline: SecurityEnvironment,
    break_env: SecurityEnvironment,
    reverts: list[ChangeEvent],
) -> dict[str, Any]:
    """Revert steps plus a verification that the result is clean."""
    reverted = revert_all(break_env, reverts, baseline)
    steps = []
    for event in reverts:
        target = event.target.split(":", 1)[1]
        current = break_env.control(target)
        base = baseline.control(target)
        if current is not None and base is not None:
            action = "revert"
        elif current is not None:
            action = "remove"
        else:
            action = "restore"
        steps.append(
            {
                "change": event.id,
                "control": target,
                "action": action,
                "from": copy.deepcopy(current.state) if current else None,
                "to": copy.deepcopy(base.state) if base else None,
            }
        )
    violations = evaluate(reverted)
    return {"steps": steps, "verification": {"clean": not violations, "violations": violations}}


def analyze(versions: list[Version]) -> Blame:
    """Full genealogy analysis of a replayed history."""
    baseline = versions[0].env
    first_break = find_first_break(versions)
    if first_break is None:
        return Blame()
    candidates = candidates_up_to(versions, first_break.index)
    summaries = {event.id: _change_summary(versions, event) for event in candidates}
    joints = joint_causes(baseline, candidates)
    reverts = minimal_revert_set(first_break.env, candidates, baseline)
    restore = restore_plan(baseline, first_break.env, reverts)
    return Blame(
        first_break={
            "version": first_break.index,
            "id": first_break.event.id if first_break.event else None,
            "ts": first_break.event.ts if first_break.event else None,
            "actor": first_break.event.actor if first_break.event else None,
            "operation": first_break.event.operation if first_break.event else None,
            "target": first_break.event.target if first_break.event else None,
            "note": first_break.event.note if first_break.event else None,
            "violations": first_break.violations,
        },
        joint_causes=[[summaries[e.id] for e in group] for group in joints],
        individually_benign=individually_benign(baseline, candidates),
        minimal_reverts=[summaries[e.id] for e in reverts],
        restore=restore,
    )