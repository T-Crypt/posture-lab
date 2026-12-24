#!/usr/bin/env python3
"""Cross-track bridge: replay sdg's reconstructed drift as scme mutation history.

scme and sdg are independent packages (no cross-imports), but they share the
posture/v0 IR and the conformance evaluator contract. This module is the seam
roadmap cross-track #1 names: it converts an sdg ChangeEvent stream (the drift
sdg reconstructed from audit logs) into the scme Mutation stream that produces
the same environment, so scme's mutation analysis (essentiality, pairs,
invariants) can run over real drift without either package depending on the
other.

adr/0008 maps the vocabulary: sdg revert is baseline-relative, scme mutation is
absolute. Forward drift replay is absolute in both tracks: sdg's ``apply_event``
sets a target to its post-change value, and the mutations here set the same
target to the same post-change value. The ``verify`` mode proves the two agree:
for a baseline and an event stream, the environment sdg replays to must equal
the environment scme produces by applying the converted mutations.

Operation mapping (adr/0004 target kinds):

- control update   -> control ``replace_state`` with the full post-change state.
  Audit logs record the complete post-update state; replace_state sets exactly
  that state, matching sdg's whole-state replace even when an update drops keys.
- principal add_group / remove_group -> the same scme principal ops.
- principal update (full-list replace) -> a diff against the baseline groups,
  emitted as add_group / remove_group mutations.
- edge create      -> edge ``add_edge`` (the event target supplies the edge id).
- edge delete      -> edge ``remove_edge``.
- edge update      -> ``remove_edge`` then ``add_edge`` with the new spec.
- audit record     -> skipped (passthrough, no state change; adr/0005).

Control create/delete have no scme counterpart (scme mutates existing controls)
and raise BridgeError; drift updates controls rather than creating them.

Run::

    PYTHONPATH=scme/src:sdg/src python3 scripts/drift_bridge.py verify \
        --baseline sdg/examples/membership.env.json \
        --events sdg/examples/audit-membership.jsonl
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

# Make the sibling packages importable when this runs as a script.
_ROOT = Path(__file__).resolve().parents[1]
for _pkg in ("scme", "sdg"):
    _src = _ROOT / _pkg / "src"
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from scme.mutations import Mutation, apply_mutations
from sdg.events import ChangeEvent, load_jsonl
from sdg.model import SecurityEnvironment
from sdg.replay import apply_event


class BridgeError(ValueError):
    """A change event has no scme mutation counterpart."""


def _edge_spec_mutation(target: str, event: ChangeEvent, op: str, suffix: str) -> Mutation:
    spec = event.state_after or {}
    return Mutation(
        target=target,
        op=op,
        target_kind="edge",
        args={
            "from": spec.get("from"),
            "to": spec.get("to"),
            "via": spec.get("via"),
            "requires": list(spec.get("requires", [])),
            "workload": spec.get("workload"),
            "id": target,
        },
        id=f"drift:{event.id}{suffix}",
    )


def drift_to_mutations(
    events: list[ChangeEvent], baseline: SecurityEnvironment
) -> list[Mutation]:
    """Convert an sdg drift history into the scme mutations that reproduce it.

    Pure: the input environment and events are never modified. Raises
    BridgeError for events with no scme counterpart (control create/delete).
    """
    mutations: list[Mutation] = []
    for event in events:
        kind, _, target = event.target.partition(":")
        if kind == "audit":
            continue  # passthrough, no state change (adr/0005)
        if kind == "control":
            if event.operation == "update":
                mutations.append(
                    Mutation(
                        target=target,
                        op="replace_state",
                        target_kind="control",
                        args={"state": dict(event.state_after or {})},
                        id=f"drift:{event.id}",
                    )
                )
            else:
                raise BridgeError(
                    f"event {event.id}: control {event.operation!r} has no scme "
                    f"counterpart (scme mutates existing controls; drift updates them)"
                )
        elif kind == "principal":
            if event.operation in ("add_group", "remove_group"):
                mutations.append(
                    Mutation(
                        target=target,
                        op=event.operation,
                        target_kind="principal",
                        args={"group": (event.state_after or {}).get("group")},
                        id=f"drift:{event.id}",
                    )
                )
            elif event.operation == "update":
                after = set((event.state_after or {}).get("groups", []))
                base = baseline.principal(target)
                before = set(base.groups) if base is not None else set()
                for group in sorted(after - before):
                    mutations.append(
                        Mutation(
                            target=target,
                            op="add_group",
                            target_kind="principal",
                            args={"group": group},
                            id=f"drift:{event.id}:add:{group}",
                        )
                    )
                for group in sorted(before - after):
                    mutations.append(
                        Mutation(
                            target=target,
                            op="remove_group",
                            target_kind="principal",
                            args={"group": group},
                            id=f"drift:{event.id}:remove:{group}",
                        )
                    )
            else:
                raise BridgeError(f"event {event.id}: unknown principal op {event.operation!r}")
        elif kind == "edge":
            if event.operation == "create":
                mutations.append(_edge_spec_mutation(target, event, "add_edge", ""))
            elif event.operation == "delete":
                mutations.append(
                    Mutation(
                        target=target, op="remove_edge", target_kind="edge",
                        args={}, id=f"drift:{event.id}",
                    )
                )
            elif event.operation == "update":
                mutations.append(
                    Mutation(
                        target=target, op="remove_edge", target_kind="edge",
                        args={}, id=f"drift:{event.id}:remove",
                    )
                )
                mutations.append(_edge_spec_mutation(target, event, "add_edge", ":add"))
            else:
                raise BridgeError(f"event {event.id}: unknown edge op {event.operation!r}")
        else:
            raise BridgeError(f"event {event.id}: unsupported target kind {kind!r}")
    return mutations


def sdg_replay(baseline: SecurityEnvironment, events: list[ChangeEvent]) -> SecurityEnvironment:
    """Replay the drift forward with sdg's own applier (the reference result)."""
    env = baseline
    for event in events:
        env = apply_event(env, event)
    return env


def scme_replay(
    baseline: SecurityEnvironment, events: list[ChangeEvent]
) -> SecurityEnvironment:
    """Replay the drift forward by converting to scme mutations and applying them."""
    return apply_mutations(baseline, drift_to_mutations(events, baseline))


def verify(baseline: SecurityEnvironment, events: list[ChangeEvent]) -> dict[str, Any]:
    """Replay both ways and report whether the results agree.

    Returns {"agree": bool, "mutations": int, "diff": str | None}. The diff is a
    human-readable summary when the two environments differ.
    """
    sdg_env = sdg_replay(baseline, events)
    mutations = drift_to_mutations(events, baseline)
    scme_env = apply_mutations(baseline, mutations)
    if sdg_env.to_dict() == scme_env.to_dict():
        return {"agree": True, "mutations": len(mutations), "diff": None}
    return {"agree": False, "mutations": len(mutations), "diff": _describe_diff(sdg_env, scme_env)}


def _describe_diff(sdg_env: SecurityEnvironment, scme_env: SecurityEnvironment) -> str:
    lines: list[str] = []
    for left, right, label in (
        (sdg_env.principals, scme_env.principals, "principal"),
        (sdg_env.controls, scme_env.controls, "control"),
        (sdg_env.edges, scme_env.edges, "edge"),
        (sdg_env.resources, scme_env.resources, "resource"),
    ):
        left_map = {x.id: x.to_dict() for x in left}
        right_map = {x.id: x.to_dict() for x in right}
        for key in sorted(set(left_map) | set(right_map)):
            if left_map.get(key) != right_map.get(key):
                lines.append(f"{label} {key}: sdg={left_map.get(key)} scme={right_map.get(key)}")
    return "\n".join(lines) or "environments differ"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    verify_p = sub.add_parser("verify", help="replay a drift both ways and compare")
    verify_p.add_argument("--baseline", required=True, help="baseline environment JSON")
    verify_p.add_argument("--events", required=True, help="sdg audit-event JSONL")
    args = parser.parse_args(argv)

    baseline = SecurityEnvironment.load(args.baseline)
    events = load_jsonl(args.events)
    result = verify(baseline, events)
    if result["agree"]:
        print(f"agree: sdg replay == scme mutation replay ({result['mutations']} mutations)")
        return 0
    print(f"DISAGREE ({result['mutations']} mutations):")
    print(result["diff"])
    return 1


if __name__ == "__main__":
    raise SystemExit(main())