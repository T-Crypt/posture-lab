"""Genealogy: which changes broke the invariant, and what restores it.

Computations answer distinct questions:

- first break: the earliest version whose evaluation is dirty.
- joint causes: minimal subsets of candidate changes that are individually
  benign (each alone on the baseline is clean) but violate together. Small
  candidate sets are enumerated exhaustively; large sets use delta debugging
  (ddmin, roadmap sdg #3), which finds minimal violating subsets of any size
  in near-linear evaluations instead of O(C(n, k)).
- minimal revert set: the smallest set of reverts (each event's target
  restored to its baseline state) that cleans the first-break environment.
  Inclusion-minimal, found by delta debugging in order. Targets can be
  controls, principals, or edges (adr/0004).
- alternative revert sets: the full lattice of inclusion-minimal revert sets
  that clean the first-break environment, so operators see every option
  (revert the exception vs revert the group grant). Small candidate sets are
  enumerated completely by recursive exclusion; large sets use the greedy
  primary plus exclusion alternatives (roadmap sdg #5).
- field-level revert: a target-granular revert restores the whole baseline
  value, so an `update` that changed several fields at once reverts all of
  them. `minimal_field_revert` splits one event into its individually
  revertible fields and returns the smallest subset whose revert to baseline
  cleans the environment, preserving the event's other changes (roadmap
  sdg #4, adr/0008). The restore plan surfaces it as a narrower option.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any

from sdg.evaluate import evaluate
from sdg.events import ChangeEvent
from sdg.model import Edge, SecurityEnvironment
from sdg.replay import Version, apply_event, replay

MAX_JOINT_SIZE = 3
MAX_JOINT_CANDIDATES = 30
MAX_ALTERNATIVE_CANDIDATES = 40
MAX_ALTERNATIVE_SETS = 64
MAX_FIELD_REVERTS_EXHAUSTIVE = 12


@dataclass
class Blame:
    first_break: dict[str, Any] | None = None
    joint_causes: list[list[dict[str, Any]]] = field(default_factory=list)
    individually_benign: dict[str, int] = field(default_factory=dict)
    minimal_reverts: list[dict[str, Any]] = field(default_factory=list)
    alternative_reverts: list[list[dict[str, Any]]] = field(default_factory=list)
    restore: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "first_break": self.first_break,
            "joint_causes": self.joint_causes,
            "individually_benign": dict(self.individually_benign),
            "minimal_reverts": self.minimal_reverts,
            "alternative_reverts": self.alternative_reverts,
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


def _snapshot(env: SecurityEnvironment, kind: str, target: str) -> Any:
    """Current value of an event target: control state, principal groups, or edge spec."""
    if kind == "control":
        control = env.control(target)
        return copy.deepcopy(control.state) if control is not None else None
    if kind == "principal":
        principal = env.principal(target)
        return list(principal.groups) if principal is not None else None
    if kind == "audit":
        return "recorded"  # passthrough events have no state to snapshot
    if kind == "edge":
        edge = env.edge(target)
        if edge is None:
            return None
        return {
            "id": edge.id,
            "from": edge.from_,
            "to": edge.to,
            "via": edge.via,
            "requires": list(edge.requires),
            "workload": edge.workload,
        }
    return None


def _change_summary(versions: list[Version], event: ChangeEvent) -> dict[str, Any]:
    """Event plus the target's value immediately before the change."""
    kind, _, target = event.target.partition(":")
    state_before: Any = None
    for version in versions:
        if version.event is event:
            if version.index > 0:
                state_before = _snapshot(versions[version.index - 1].env, kind, target)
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
    """Restore the event's target to its baseline value, or remove/restore it.

    Works for all three target kinds (adr/0004): control state, principal
    group membership, and edge presence/spec.
    """
    out = env.clone()
    kind, _, target = event.target.partition(":")
    if kind == "audit":
        return out  # passthrough events have nothing to revert (adr/0005)
    if kind == "control":
        base_control = baseline.control(target)
        control = out.control(target)
        if base_control is None:
            if control is not None:
                out.controls.remove(control)
        elif control is None:
            out.controls.append(copy.deepcopy(base_control))
        else:
            control.state = copy.deepcopy(base_control.state)
    elif kind == "principal":
        base_principal = baseline.principal(target)
        principal = out.principal(target)
        if base_principal is None:
            if principal is not None:
                out.principals.remove(principal)
        elif principal is None:
            out.principals.append(copy.deepcopy(base_principal))
        else:
            principal.groups = list(base_principal.groups)
    elif kind == "edge":
        base_edge = baseline.edge(target)
        current_edge = out.edge(target)
        if base_edge is None:
            if current_edge is not None:
                out.edges.remove(current_edge)
        elif current_edge is None:
            out.edges.append(copy.deepcopy(base_edge))
        else:
            out.edges[out.edges.index(current_edge)] = copy.deepcopy(base_edge)
    out.validate()
    return out


def revert_all(env: SecurityEnvironment, events: list[ChangeEvent], baseline: SecurityEnvironment) -> SecurityEnvironment:
    out = env.clone()
    for event in events:
        out = _revert(out, event, baseline)
    return out


# --- field-level revert (roadmap sdg #4, adr/0008) ---
#
# A target-granular revert restores the whole baseline value of a target, so an
# `update` that changed several fields at once reverts all of them - not only
# the field that broke the invariant. Field-level revert splits one event into
# its individually revertible fields and finds the smallest subset whose revert
# to baseline cleans the environment.

_ABSENT = object()  # sentinel: the field should not be present after revert


@dataclass(frozen=True)
class FieldRevert:
    """One field of an event's target, revertible to its baseline value alone.

    `restore` is the baseline value to put back; `_ABSENT` means the field
    should not be present afterward (drop a state key, a group membership, or
    the whole edge). Principal group membership has no value, so `restore` is
    only ever `_ABSENT` (drop) or `True` (keep/ensure).
    """

    kind: str  # "control" / "principal" / "edge"
    target: str  # target id, without the kind prefix
    field: str  # state key / group name / edge attribute; "*" = the whole target
    restore: Any

    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind, "target": self.target, "field": self.field}


def _control_field_reverts(target: str, event: ChangeEvent, baseline: SecurityEnvironment) -> list[FieldRevert]:
    base_state = _snapshot(baseline, "control", target)
    if base_state is None:
        # The control did not exist in the baseline: the whole control is the change.
        return [FieldRevert("control", target, "*", _ABSENT)]
    before = event.state_before or {}
    after = event.state_after or {}
    fields: list[FieldRevert] = []
    for key in sorted(set(before) | set(after)):
        if before.get(key, _ABSENT) != after.get(key, _ABSENT):
            fields.append(FieldRevert("control", target, key, copy.deepcopy(base_state.get(key, _ABSENT))))
    return fields


def _principal_field_reverts(target: str, event: ChangeEvent, baseline: SecurityEnvironment) -> list[FieldRevert]:
    base_groups = set(_snapshot(baseline, "principal", target) or [])
    after = event.state_after or {}
    op = event.operation
    if op in ("add_group", "remove_group"):
        group = after.get("group")
        changed = {group} if group else set()
    elif op == "update":
        before_groups = set((event.state_before or {}).get("groups", []))
        after_groups = set(after.get("groups", []))
        changed = before_groups ^ after_groups  # added and removed groups
    else:
        changed = set()
    return [
        FieldRevert("principal", target, group, True if group in base_groups else _ABSENT)
        for group in sorted(changed)
    ]


def _edge_field_reverts(target: str, event: ChangeEvent, baseline: SecurityEnvironment) -> list[FieldRevert]:
    base_edge = _snapshot(baseline, "edge", target)
    op = event.operation
    if op == "create":
        return [FieldRevert("edge", target, "*", _ABSENT)]  # revert = remove the edge
    if op == "delete":
        if base_edge is None:
            return []
        return [FieldRevert("edge", target, "*", copy.deepcopy(base_edge))]  # revert = restore
    if op == "update":
        before = event.state_before or {}
        after = event.state_after or {}
        if base_edge is None:
            return [FieldRevert("edge", target, "*", _ABSENT)]
        fields: list[FieldRevert] = []
        for attr in ("from", "to", "via", "requires", "workload"):
            if before.get(attr, _ABSENT) != after.get(attr, _ABSENT):
                fields.append(
                    FieldRevert("edge", target, attr, copy.deepcopy(base_edge.get(attr, _ABSENT)))
                )
        return fields
    return []


def field_reverts(event: ChangeEvent, baseline: SecurityEnvironment) -> list[FieldRevert]:
    """The individually revertible fields of `event`, each to its baseline value.

    An `update` that touched several state keys, groups, or edge attributes at
    once yields one FieldRevert per changed field, so a revert can be narrowed
    to just the field that broke the invariant.
    """
    kind, _, target = event.target.partition(":")
    if kind == "control":
        return _control_field_reverts(target, event, baseline)
    if kind == "principal":
        return _principal_field_reverts(target, event, baseline)
    if kind == "edge":
        return _edge_field_reverts(target, event, baseline)
    return []  # audit passthrough (adr/0005)


def _apply_field_revert(env: SecurityEnvironment, fr: FieldRevert) -> SecurityEnvironment:
    out = env.clone()
    if fr.kind == "control":
        control = out.control(fr.target)
        if control is None:
            return out
        if fr.field == "*":
            if fr.restore is _ABSENT:
                out.controls.remove(control)
        elif fr.restore is _ABSENT:
            control.state.pop(fr.field, None)
        else:
            control.state[fr.field] = copy.deepcopy(fr.restore)
    elif fr.kind == "principal":
        principal = out.principal(fr.target)
        if principal is None:
            return out
        if fr.restore is _ABSENT:
            principal.groups = [g for g in principal.groups if g != fr.field]
        elif fr.field not in principal.groups:
            principal.groups.append(fr.field)
    elif fr.kind == "edge":
        edge = out.edge(fr.target)
        if fr.field == "*":
            if fr.restore is _ABSENT:
                if edge is not None:
                    out.edges.remove(edge)
            else:
                spec = fr.restore
                new_edge = Edge(
                    id=spec["id"],
                    from_=spec["from"],
                    to=spec["to"],
                    via=spec["via"],
                    requires=list(spec.get("requires", [])),
                    workload=spec.get("workload"),
                )
                if edge is not None:
                    out.edges[out.edges.index(edge)] = new_edge
                else:
                    out.edges.append(new_edge)
        elif edge is not None:
            attr = "from_" if fr.field == "from" else fr.field
            setattr(edge, attr, copy.deepcopy(fr.restore))
    out.validate()
    return out


def apply_field_reverts(env: SecurityEnvironment, reverts: list[FieldRevert]) -> SecurityEnvironment:
    out = env.clone()
    for fr in reverts:
        out = _apply_field_revert(out, fr)
    return out


def minimal_field_revert(
    break_env: SecurityEnvironment,
    event: ChangeEvent,
    baseline: SecurityEnvironment,
) -> tuple[SecurityEnvironment, list[FieldRevert] | None]:
    """Smallest subset of `event`'s changed fields whose revert cleans the break.

    Returns (env, chosen). `chosen` is the list of FieldRevert applied, or None
    when no subset of this event's fields cleans the environment (the break also
    involves changes outside this event). Exhaustive over subsets for small
    field counts (the common case is one to three changed fields); greedy
    reduction beyond MAX_FIELD_REVERTS_EXHAUSTIVE.
    """
    fields = field_reverts(event, baseline)
    if not fields or not evaluate(break_env):
        return break_env, []
    n = len(fields)
    chosen: list[FieldRevert] | None = None
    if n <= MAX_FIELD_REVERTS_EXHAUSTIVE:
        for size in range(1, n + 1):
            for combo in combinations(range(n), size):
                candidate = [fields[i] for i in combo]
                if not evaluate(apply_field_reverts(break_env, candidate)):
                    chosen = candidate
                    break
            if chosen is not None:
                break
    else:
        chosen = list(fields)
        for fr in list(chosen):
            trial = [f for f in chosen if f is not fr]
            if not evaluate(apply_field_reverts(break_env, trial)):
                chosen = trial
        if evaluate(apply_field_reverts(break_env, chosen)):
            chosen = None
    if chosen is None:
        return break_env, None
    return apply_field_reverts(break_env, chosen), chosen


def _split_indices(indices: list[int], n: int) -> list[list[int]]:
    """Split a list of indices into n contiguous chunks (ddmin granularity)."""
    size = (len(indices) + n - 1) // n
    return [indices[i : i + size] for i in range(0, len(indices), size)]


def ddmin_minimal_violation(
    candidates: list[Any],
    violates: Callable[[list[Any]], bool],
    indices: list[int] | None = None,
) -> list[int] | None:
    """Delta-debugging reduction to one minimal violating subset.

    `violates` decides the predicate over a subset of `candidates`; `indices`
    (default: every candidate) must violate as a whole. Returns a minimal
    subset of candidate indices that violates, or None if the input does not
    violate.

    Zeller's ddmin: bisect the set into chunks, test each chunk and each
    complement, and widen the granularity when neither reduces. A final
    single-element pass guarantees the result is inclusion-minimal. Finds the
    subset in near-linear evaluations where exhaustive enumeration is
    O(C(n, k)) (roadmap sdg #3).
    """
    working = list(indices) if indices is not None else list(range(len(candidates)))
    if not violates([candidates[i] for i in working]):
        return None
    n = 2
    while len(working) > 1:
        chunks = _split_indices(working, n)
        reduced = False
        for chunk in chunks:
            if violates([candidates[i] for i in chunk]):
                working, n, reduced = list(chunk), 2, True
                break
        if not reduced:
            chunk_sets = [set(c) for c in chunks]
            for chunk, chunk_set in zip(chunks, chunk_sets):
                complement = [i for i in working if i not in chunk_set]
                if violates([candidates[i] for i in complement]):
                    working, n, reduced = complement, 2, True
                    break
        if not reduced:
            if n >= len(working):
                break
            n = min(n * 2, len(working))
    # inclusion-minimality: drop any single index whose removal keeps the violation
    changed = True
    while changed and len(working) > 1:
        changed = False
        for i in list(working):
            trial = [j for j in working if j != i]
            if violates([candidates[j] for j in trial]):
                working, changed = trial, True
                break
    return working


def _joint_causes_exhaustive(
    baseline: SecurityEnvironment, candidates: list[ChangeEvent]
) -> list[list[ChangeEvent]]:
    """All inclusion-minimal violating subsets, enumerated up to MAX_JOINT_SIZE."""
    n = len(candidates)
    violating: list[tuple[int, ...]] = []
    for size in range(1, MAX_JOINT_SIZE + 1):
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


def _joint_causes_delta(
    baseline: SecurityEnvironment, candidates: list[ChangeEvent]
) -> list[list[ChangeEvent]]:
    """Scalable joint-cause search via delta debugging (roadmap sdg #3).

    Used when the candidate set is too large for combinatorial enumeration.
    Bisects to a minimal violating subset, then surfaces alternative minimal
    subsets by excluding one member of the primary at a time. For monotonic
    predicates - the common case, where adding changes does not clear a
    violation - these match what the exhaustive path would enumerate.
    """

    def violates(subset: list[ChangeEvent]) -> bool:
        return bool(evaluate(_apply_all(baseline, subset)))

    found: list[frozenset[int]] = []
    primary = ddmin_minimal_violation(candidates, violates)
    if primary is not None:
        found.append(frozenset(primary))

    # Alternative minimal subsets: a different minimal set avoids at least one
    # member of the primary, so re-run ddmin with that member excluded.
    if primary:
        for i in primary:
            remaining = [j for j in range(len(candidates)) if j != i]
            alt = ddmin_minimal_violation(candidates, violates, indices=remaining)
            if alt is not None:
                candidate_set = frozenset(alt)
                if candidate_set not in found and not any(
                    candidate_set < existing for existing in found
                ):
                    found.append(candidate_set)

    minimal = [
        combo for combo in found if not any(other < combo for other in found if other != combo)
    ]
    return [[candidates[i] for i in sorted(combo)] for combo in minimal]


def joint_causes(baseline: SecurityEnvironment, candidates: list[ChangeEvent]) -> list[list[ChangeEvent]]:
    """Minimal subsets of candidates that violate together on a clean baseline.

    Small candidate sets (up to MAX_JOINT_CANDIDATES) are enumerated
    exhaustively, which is complete up to MAX_JOINT_SIZE and finds every
    minimal subset. Larger sets fall back to delta debugging, which finds
    minimal violating subsets of any size in near-linear evaluations instead
    of O(C(n, k)) (roadmap sdg #3).
    """
    if len(candidates) > MAX_JOINT_CANDIDATES:
        return _joint_causes_delta(baseline, candidates)
    return _joint_causes_exhaustive(baseline, candidates)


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


def _revert_lattice_exhaustive(
    break_env: SecurityEnvironment,
    candidates: list[ChangeEvent],
    baseline: SecurityEnvironment,
    max_sets: int,
) -> list[list[ChangeEvent]]:
    """All inclusion-minimal cleaning subsets by recursive exclusion.

    Complete when the cleaning predicate is monotone - reverting further
    changes never reopens a violation - which holds for these environments.
    Each distinct candidate set is visited once; the result count is bounded
    by `max_sets`.
    """

    def cleans(subset: list[ChangeEvent]) -> bool:
        return not evaluate(revert_all(break_env, subset, baseline))

    found: set[frozenset[int]] = set()
    visited: set[frozenset[int]] = set()

    def recurse(available: list[int]) -> None:
        key = frozenset(available)
        if key in visited or len(found) >= max_sets:
            return
        visited.add(key)
        reductions = []
        for i in available:
            trial = [j for j in available if j != i]
            if cleans([candidates[j] for j in trial]):
                reductions.append(trial)
        if not reductions:
            found.add(key)
            return
        for trial in reductions:
            recurse(trial)

    recurse(list(range(len(candidates))))
    minimal = [fs for fs in found if not any(other < fs for other in found if other != fs)]
    minimal.sort(key=lambda fs: tuple(sorted(fs)))
    return [[candidates[i] for i in sorted(fs)] for fs in minimal]


def _revert_lattice_delta(
    break_env: SecurityEnvironment,
    candidates: list[ChangeEvent],
    baseline: SecurityEnvironment,
    max_sets: int,
) -> list[list[ChangeEvent]]:
    """Scalable minimal revert sets for large candidate sets.

    Greedy primary (minimal_revert_set, near-linear evaluations) plus
    alternatives by exclusion: re-run the greedy reduction with one primary
    member removed. Finds minimal sets of any size; for monotone predicates
    these cover the common alternatives the exhaustive lattice would report.
    """
    index_of = {id(event): i for i, event in enumerate(candidates)}
    found: list[frozenset[int]] = []

    primary = minimal_revert_set(break_env, candidates, baseline)
    found.append(frozenset(index_of[id(event)] for event in primary))

    for i in sorted(found[0]):
        if len(found) >= max_sets:
            break
        excluded = candidates[i]
        remaining = [event for event in candidates if event is not excluded]
        alt = minimal_revert_set(break_env, remaining, baseline)
        # minimal_revert_set returns the whole input when no subset of it
        # cleans; an alternative that does not clean the break is not an option.
        if evaluate(revert_all(break_env, alt, baseline)):
            continue
        alt_key = frozenset(index_of[id(event)] for event in alt)
        if alt_key not in found and not any(alt_key < existing for existing in found):
            found.append(alt_key)

    minimal = [fs for fs in found if not any(other < fs for other in found if other != fs)]
    minimal.sort(key=lambda fs: tuple(sorted(fs)))
    return [[candidates[i] for i in sorted(fs)] for fs in minimal]


def alternative_revert_sets(
    break_env: SecurityEnvironment,
    candidates: list[ChangeEvent],
    baseline: SecurityEnvironment,
    max_sets: int = MAX_ALTERNATIVE_SETS,
) -> list[list[ChangeEvent]]:
    """All inclusion-minimal revert sets that clean the first-break environment.

    Small candidate sets (up to MAX_ALTERNATIVE_CANDIDATES) are enumerated
    completely by recursive exclusion, which finds minimal sets of any size.
    Larger sets fall back to the greedy primary plus exclusion alternatives,
    which scales to near-linear evaluations per set (roadmap sdg #5).
    Deterministic: results are sorted by candidate index.
    """
    if len(candidates) > MAX_ALTERNATIVE_CANDIDATES:
        return _revert_lattice_delta(break_env, candidates, baseline, max_sets)
    return _revert_lattice_exhaustive(break_env, candidates, baseline, max_sets)


def restore_plan(
    baseline: SecurityEnvironment,
    break_env: SecurityEnvironment,
    reverts: list[ChangeEvent],
) -> dict[str, Any]:
    """Revert steps plus a verification that the result is clean."""
    reverted = revert_all(break_env, reverts, baseline)
    steps = []
    for event in reverts:
        kind, _, target = event.target.partition(":")
        before = _snapshot(break_env, kind, target)
        after = _snapshot(baseline, kind, target)
        if before is None and after is not None:
            action = "restore"
        elif before is not None and after is None:
            action = "remove"
        else:
            action = "revert"
        steps.append(
            {
                "change": event.id,
                "target_kind": kind,
                "target": target,
                "action": action,
                "from": before,
                "to": after,
            }
        )
    violations = evaluate(reverted)
    plan: dict[str, Any] = {
        "steps": steps,
        "verification": {"clean": not violations, "violations": violations},
    }
    # A single-event revert can often be narrowed: revert only the field that
    # broke the invariant and preserve the event's other changes (adr/0008).
    if len(reverts) == 1:
        event = reverts[0]
        field_env, chosen = minimal_field_revert(break_env, event, baseline)
        if chosen is not None:
            all_fields = field_reverts(event, baseline)
            chosen_names = {f.field for f in chosen}
            preserved = sorted(f.field for f in all_fields if f.field not in chosen_names)
            if preserved:
                plan["narrower_field_revert"] = {
                    "change": event.id,
                    "revert_fields": sorted(chosen_names),
                    "preserved_fields": preserved,
                    "verification": {"clean": not evaluate(field_env)},
                }
    return plan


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
    alternatives = alternative_revert_sets(first_break.env, candidates, baseline)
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
        alternative_reverts=[[summaries[e.id] for e in group] for group in alternatives],
        restore=restore,
    )