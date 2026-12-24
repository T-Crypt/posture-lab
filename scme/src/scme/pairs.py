"""Pairwise interaction detection: which changes matter only in combination.

Single-disable essentiality (essential.py) answers "which controls are
load-bearing alone?" It misses the case where each change is individually
redundant but the pair breaks the invariant - the membership fixture's g1
(control grants a group) + g2 (a principal joins that group) is exactly that:
each is clean alone, together they open a path.

This module generalizes over any mutation set. A pair (a, b) interacts when
applying both produces at least one violation that neither produces alone
(measured against the baseline, when given - the same rule minimize uses).
Pairs whose members are both individually clean are the classic interacting
case; a pair can also contribute a violation beyond a load-bearing member.

Complexity is O(n^2) evaluations for n mutations. Fine for control counts in
the tens; large histories are roadmap (delta debugging on the apply side).
"""

from __future__ import annotations

from typing import Any

from scme.evaluator import evaluate
from scme.minimize import violation_key
from scme.model import SecurityEnvironment
from scme.mutations import Mutation, apply_mutations


def _violation_dicts(env, mutated) -> list[dict[str, Any]]:
    return [v.to_dict() for v in evaluate(mutated)]


def pairwise_interactions(
    env: SecurityEnvironment,
    mutations: list[Mutation],
    baseline: SecurityEnvironment | None = None,
) -> dict[str, Any]:
    """Classify a mutation set into load-bearing singles and interacting pairs.

    Returns a dict with:
      singles: labels of mutations that produce a violation on their own
      interacting_pairs: list of {mutations, both_clean, violations} where
        `violations` are the ones that appear only when both are applied
      baseline_violations: count the baseline already carries (0 when none)

    With `baseline`, only violations beyond the baseline's own count as new,
    so an environment that already violates (a report-only reachability
    inventory) does not make every pair look interacting.
    """
    base_keys = (
        {violation_key(v) for v in evaluate(baseline)}  # type: ignore[arg-type]
        if baseline is not None
        else set()
    )

    def new_keys(applied: list[Mutation]) -> set[tuple[str, str, tuple[str, ...]]]:
        mutated = apply_mutations(env, applied)  # type: ignore[arg-type]
        return {violation_key(v) for v in evaluate(mutated)} - base_keys

    # Violations each mutation produces alone, and the full violation dicts for
    # reporting. Computed once; pairs reuse them.
    alone_keys: dict[int, set] = {}
    for index, mutation in enumerate(mutations):
        alone_keys[index] = new_keys([mutation])

    singles = [mutations[i].label for i in range(len(mutations)) if alone_keys[i]]

    interacting_pairs: list[dict[str, Any]] = []
    for i in range(len(mutations)):
        for j in range(i + 1, len(mutations)):
            together = new_keys([mutations[i], mutations[j]])
            unique = together - alone_keys[i] - alone_keys[j]
            if not unique:
                continue
            # Rebuild the violation dicts for just the unique keys, so the
            # report names the exposures the pair newly opens.
            mutated = apply_mutations(env, [mutations[i], mutations[j]])  # type: ignore[arg-type]
            unique_violations = [
                v.to_dict() for v in evaluate(mutated) if violation_key(v) in unique
            ]
            interacting_pairs.append(
                {
                    "mutations": [mutations[i].label, mutations[j].label],
                    "both_clean": not alone_keys[i] and not alone_keys[j],
                    "violations": unique_violations,
                }
            )

    return {
        "singles": singles,
        "interacting_pairs": interacting_pairs,
        "baseline_violations": len(base_keys),
    }