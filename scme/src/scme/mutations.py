"""Mutation application: pure transformation of an environment.

A mutation weakens the environment at one target. Targets come in three kinds
(adr/0004):

- control (default): ops transform the control's state.
- principal: ops change group membership.
- edge / environment: ops add or remove reachability edges.

Applying mutations returns a new environment; the input environment is never
modified (AGENTS.md purity rule).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scme.io import InputError, load_document
from scme.model import SecurityEnvironment
from scme.modules import ENV_OPS, MUTATION_OPS, PRINCIPAL_OPS, RegistryError

TARGET_KINDS = ("control", "principal", "edge")


@dataclass(frozen=True)
class Mutation:
    target: str
    op: str
    target_kind: str = "control"
    args: dict[str, Any] = field(default_factory=dict)
    id: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any], index: int | None = None) -> Mutation:
        where = f"mutation {index}" if index is not None else "mutation"
        op = data.get("op")
        if not isinstance(op, str) or not op:
            raise RegistryError(f"{where}: 'op' is required")
        args = data.get("args", {})
        if not isinstance(args, dict):
            raise RegistryError(f"{where}: 'args' must be an object")
        for kind in TARGET_KINDS:
            target = data.get(kind)
            if target is not None:
                if not isinstance(target, str) or not target:
                    raise RegistryError(f"{where}: {kind!r} target must be a non-empty string")
                return cls(target=target, op=op, target_kind=kind, args=dict(args), id=data.get("id"))
        raise RegistryError(f"{where}: one of 'control', 'principal', or 'edge' is required")

    @property
    def label(self) -> str:
        if self.id:
            return self.id
        if self.target_kind == "control":
            return f"{self.target}:{self.op}"
        return f"{self.target_kind}:{self.target}:{self.op}"


def load_mutations(path: str | Path) -> list[Mutation]:
    """Load a mutation set: {"mutations": [...]} or a bare list, from JSON or YAML.

    Mutations without an id get positional ids m1, m2, ... so reports can
    reference them.
    """
    try:
        data = load_document(path)
    except InputError as exc:
        raise RegistryError(str(exc)) from exc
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
                target=mutation.target,
                op=mutation.op,
                target_kind=mutation.target_kind,
                args=mutation.args,
                id=f"m{index}",
            )
        mutations.append(mutation)
    return mutations


def apply_mutations(env: SecurityEnvironment, mutations: list[Mutation]) -> SecurityEnvironment:
    """Return a new environment with every mutation applied, in order."""
    out = env.clone()
    for mutation in mutations:
        _apply_one(out, mutation)
    out.validate()
    return out


def _apply_one(env: SecurityEnvironment, mutation: Mutation) -> None:
    if mutation.target_kind == "control":
        control = env.control(mutation.target)
        if control is None:
            raise RegistryError(f"mutation {mutation.label}: unknown control {mutation.target!r}")
        fn = MUTATION_OPS.get(mutation.op)
        if fn is None:
            raise RegistryError(_unknown_op(mutation))
        control.state = fn(control.state, mutation.args, control)
    elif mutation.target_kind == "principal":
        principal = env.principal(mutation.target)
        if principal is None:
            raise RegistryError(f"mutation {mutation.label}: unknown principal {mutation.target!r}")
        fn = PRINCIPAL_OPS.get(mutation.op)
        if fn is None:
            raise RegistryError(_unknown_op(mutation))
        fn(principal, mutation.args)
    elif mutation.target_kind == "edge":
        fn = ENV_OPS.get(mutation.op)
        if fn is None:
            raise RegistryError(_unknown_op(mutation))
        fn(env, mutation.target, mutation.args)
    else:
        raise RegistryError(
            f"mutation {mutation.label}: unknown target kind {mutation.target_kind!r}; "
            f"known kinds: {list(TARGET_KINDS)}"
        )


def _unknown_op(mutation: Mutation) -> str:
    registries = {"control": MUTATION_OPS, "principal": PRINCIPAL_OPS, "edge": ENV_OPS}
    known = sorted(registries[mutation.target_kind])
    return (
        f"mutation {mutation.label}: unknown op {mutation.op!r} for target kind "
        f"{mutation.target_kind!r}; registered ops: {known}"
    )