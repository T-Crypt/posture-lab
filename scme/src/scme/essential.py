"""Control essentiality: which controls are load-bearing?

v0 metric: disable each control alone and count violations. A control is
load-bearing when disabling it alone uncovers at least one new violation.
Controls that are individually redundant (their path is still guarded by
another control) show up as not load-bearing; that is the "which controls are
redundant?" answer. Pairwise interactions are the mutate command's job.
"""

from __future__ import annotations

from typing import Any

from scme.evaluator import evaluate
from scme.model import SecurityEnvironment
from scme.modules import RegistryError
from scme.mutations import Mutation, apply_mutations


def essentiality(env: SecurityEnvironment) -> list[dict[str, Any]]:
    baseline_count = len(evaluate(env))
    rows: list[dict[str, Any]] = []
    for control in env.controls:
        mutation = Mutation(control=control.id, op="disable", args={}, id=f"disable:{control.id}")
        row: dict[str, Any] = {
            "control": control.id,
            "class": control.control_class,
            "kind": control.kind,
            "baseline_violations": baseline_count,
            "violations_when_disabled": None,
            "load_bearing": None,
            "note": None,
        }
        try:
            mutated = apply_mutations(env, [mutation])
        except RegistryError as exc:
            row["note"] = str(exc)
            rows.append(row)
            continue
        count = len(evaluate(mutated))
        row["violations_when_disabled"] = count
        row["load_bearing"] = count > baseline_count
        rows.append(row)
    return rows