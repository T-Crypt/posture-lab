"""Delta debugging over mutation sets: the smallest set that still violates.

Given a mutation set that produces at least one violation, try removing each
mutation in order. A mutation whose removal keeps the violation is redundant
for this outcome and is dropped. The result is inclusion-minimal: no proper
subset of it still violates. It is not necessarily minimum cardinality;
pairwise search for overlapping minimal sets is roadmap (docs/roadmap.md).
"""

from __future__ import annotations

from scme.evaluator import evaluate
from scme.mutations import Mutation, apply_mutations


def minimize(env: object, mutations: list[Mutation]) -> list[Mutation]:
    """Return an inclusion-minimal subset of `mutations` that still violates."""
    if not evaluate(apply_mutations(env, mutations)):  # type: ignore[arg-type]
        return []
    kept = list(mutations)
    for candidate in list(kept):
        trial = [m for m in kept if m is not candidate]
        if evaluate(apply_mutations(env, trial)):  # type: ignore[arg-type]
            kept = trial
    return kept