"""Deterministic evaluator: which protected resources are reachable, and how.

Semantics (docs/architecture.md):

- An edge is blocked when at least one control in its `requires` list is
  effective for the traversing principal. An edge with no required controls
  is never blocked.
- An open path is a simple path whose edges are all unblocked.
- Invariant v0 (protected_resources): for every resource with
  protection=required, no open path may exist from any principal outside the
  resource's admin_groups. Each such path is one violation.

Path enumeration is DFS in file order with a per-pair cap (MAX_PATHS). No
randomness, no clocks: the same inputs always produce the same report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from scme.controls import is_effective
from scme.model import Edge, SecurityEnvironment

MAX_PATHS = 64


@dataclass
class Violation:
    resource: str
    principal: str
    path: list[str] = field(default_factory=list)  # edge ids, in traversal order
    weakened_controls: list[str] = field(default_factory=list)  # set when a baseline is given

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "resource": self.resource,
            "principal": self.principal,
            "path": list(self.path),
        }
        if self.weakened_controls:
            out["weakened_controls"] = list(self.weakened_controls)
        return out


def _edges_from(env: SecurityEnvironment, node_id: str) -> list[Edge]:
    return [e for e in env.edges if e.from_ == node_id]


def _edge_blocked(env: SecurityEnvironment, edge: Edge, principal: Any) -> bool:
    """True when at least one required control still guards this edge."""
    for cid in edge.requires:
        control = env.control(cid)
        if control is not None and is_effective(control, principal, edge):
            return True
    return False


def open_paths(env: SecurityEnvironment, principal_id: str, resource_id: str) -> list[list[str]]:
    """Simple paths (as edge ids) from principal to resource using only unblocked edges."""
    principal = env.principal(principal_id)
    if principal is None:
        raise ValueError(f"unknown principal {principal_id!r}")
    results: list[list[str]] = []

    def walk(current_id: str, path: list[str], visited: set[str]) -> None:
        if len(results) >= MAX_PATHS:
            return
        for edge in _edges_from(env, current_id):
            if edge.to in visited:
                continue
            if _edge_blocked(env, edge, principal):
                continue
            if edge.to == resource_id:
                results.append([*path, edge.id])
            else:
                walk(edge.to, [*path, edge.id], visited | {edge.to})

    walk(principal_id, [], {principal_id})
    return results


def _weakened(
    env: SecurityEnvironment, baseline: SecurityEnvironment, principal_id: str, path: list[str]
) -> list[str]:
    """Controls that were effective in the baseline but are not anymore, on this path."""
    weakened: set[str] = set()
    for eid in path:
        edge = env.edge(eid)
        if edge is None:
            continue
        for cid in edge.requires:
            current = env.control(cid)
            before = baseline.control(cid)
            principal = env.principal(principal_id)
            if current is None or before is None or principal is None:
                continue
            if is_effective(before, principal, edge) and not is_effective(current, principal, edge):
                weakened.add(cid)
    return sorted(weakened)


def evaluate(env: SecurityEnvironment, baseline: SecurityEnvironment | None = None) -> list[Violation]:
    """All protected-resource invariant violations in `env`.

    When `baseline` is given, each violation also reports the controls that
    were effective in the baseline but are ineffective now (newly weakened).
    """
    violations: list[Violation] = []
    for resource in env.resources:
        if resource.protection != "required":
            continue
        for principal in env.principals:
            if set(principal.groups) & set(resource.admin_groups):
                continue
            for path in open_paths(env, principal.id, resource.id):
                violation = Violation(resource=resource.id, principal=principal.id, path=path)
                if baseline is not None:
                    violation.weakened_controls = _weakened(env, baseline, principal.id, path)
                violations.append(violation)
    return violations


def report(env: SecurityEnvironment, baseline: SecurityEnvironment | None = None) -> dict[str, Any]:
    """Machine-readable evaluation result, stable for diffing."""
    violations = evaluate(env, baseline)
    return {
        "ok": not violations,
        "violations": [v.to_dict() for v in violations],
        "stats": {
            "environment": env.meta.get("name"),
            "provider": env.meta.get("provider", "generic"),
            "principals": len(env.principals),
            "resources": len(env.resources),
            "controls": len(env.controls),
            "edges": len(env.edges),
            "protected_resources": sum(1 for r in env.resources if r.protection == "required"),
        },
    }