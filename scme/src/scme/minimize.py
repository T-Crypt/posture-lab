"""Delta debugging over mutation sets: the smallest set that still violates.

Given a mutation set that produces at least one violation, try removing each
mutation in order. A mutation whose removal keeps the violation is redundant
for this outcome and is dropped. The result is inclusion-minimal: no proper
subset of it still violates. It is not necessarily minimum cardinality;
pairwise search for overlapping minimal sets is roadmap (docs/roadmap.md).

With `baseline`, "still violates" means violations beyond the baseline's own:
environments that already carry violations (a report-only reachability
inventory, adr/0007) minimize against what the mutations newly open, not
against their pre-existing state.
"""

from __future__ import annotations

from scme.evaluator import Violation, evaluate
from scme.mutations import Mutation, apply_mutations


def violation_key(v: Violation) -> tuple[str, str, tuple[str, ...]]:
    """Stable identity of a violation for delta comparison (resource, principal, path)."""
    return (v.resource, v.principal, tuple(v.path))


def minimize(
    env: object,
    mutations: list[Mutation],
    baseline: object | None = None,
) -> list[Mutation]:
    """Return an inclusion-minimal subset of `mutations` that still violates.

    With `baseline`, only violations the mutations introduce beyond the
    baseline count; a mutation set whose violations are all pre-existing is
    minimal (empty) rather than trivially violating.
    """
    base_keys = (
        {violation_key(v) for v in evaluate(baseline)}  # type: ignore[arg-type]
        if baseline is not None
        else set()
    )

    def still_violates(trial: list[Mutation]) -> bool:
        current = {violation_key(v) for v in evaluate(apply_mutations(env, trial))}  # type: ignore[arg-type]
        return bool(current - base_keys)

    if not still_violates(mutations):
        return []
    kept = list(mutations)
    for candidate in list(kept):
        trial = [m for m in kept if m is not candidate]
        if still_violates(trial):
            kept = trial
    return kept