"""Mutation application: pure transformation of an environment.

A mutation weakens one control. Applying mutations returns a new environment;
the input environment is never modified (AGENTS.md purity rule).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scme.model import SecurityEnvironment
from scme.modules import MUTATION_OPS, RegistryError


@dataclass(frozen=True)
class Mutation:
    control: str
    op: str
    args: dict[str, Any] = field(default_factory=dict)
    id: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any], index: int | None = None) -> Mutation:
        cid = data.get("control")
        op = data.get("op")
        if not isinstance(cid, str) or not cid:
            raise RegistryError(f"mutation {index}: 'control' is required")
        if not isinstance(op, str) or not op:
            raise RegistryError(f"mutation {index}: 'op' is required")
        args = data.get("args", {})
        if not isinstance(args, dict):
            raise RegistryError(f"mutation {index}: 'args' must be an object")
        return cls(control=cid, op=op, args=dict(args), id=data.get("id"))

    @property
    def label(self) -> str:
        return self.id or f"{self.control}:{self.op}"


def load_mutations(path: str | Path) -> list[Mutation]:
    """Load a mutation set: {"mutations": [...]} or a bare JSON list.

    Mutations without an id get positional ids m1, m2, ... so reports can
    reference them.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        entries = data.get("mutations")
    else:
        entries = data
    if not isinstance(entries, list):
        raise RegistryError(f"{path}: expected an object with a 'mutations' list, or a bare list")
    mutations = []
    for index, entry in enumerate(entries, start=1):
        mutation = Mutation.from_dict(entry, index)
        if mutation.id is None:
            mutation = Mutation(
                control=mutation.control, op=mutation.op, args=mutation.args, id=f"m{index}"
            )
        mutations.append(mutation)
    return mutations


def apply_mutations(env: SecurityEnvironment, mutations: list[Mutation]) -> SecurityEnvironment:
    """Return a new environment with every mutation applied, in order."""
    out = env.clone()
    for mutation in mutations:
        control = out.control(mutation.control)
        if control is None:
            raise RegistryError(f"mutation {mutation.label}: unknown control {mutation.control!r}")
        fn = MUTATION_OPS.get(mutation.op)
        if fn is None:
            raise RegistryError(
                f"mutation {mutation.label}: unknown op {mutation.op!r}; "
                f"registered ops: {sorted(MUTATION_OPS)}"
            )
        control.state = fn(control.state, mutation.args, control)
    return out