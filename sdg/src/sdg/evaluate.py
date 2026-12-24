"""Deterministic invariant evaluator: sdg's own implementation of posture/v0.

Same semantics as scme's evaluator, contracted by
schema/conformance/v0/evaluator-cases.json. The code is deliberately
independent so the two tracks can diverge without breaking each other
(docs/adr/0001-two-independent-tracks.md).

Semantics:
- An edge is blocked when at least one control in its `requires` list is
  effective for the traversing principal.
- An open path is a simple path whose edges are all unblocked.
- Invariant v0: no open path from any non-admin principal to a resource with
  protection=required. Each such path is one violation.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sdg.model import Control, DriftError, Edge, Principal, SecurityEnvironment

MAX_PATHS = 64

EffectiveFn = Callable[[dict[str, Any], Principal, Edge], bool]


def _mfa_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    return bool(state.get("enforced", False)) and principal.id not in state.get("exceptions", [])


def _policy_active_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    return bool(state.get("active", False))


def _conditional_access_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    # Mirrors scme.modules.core.conditional_access_effective (adr/0007):
    # exclusions win; empty include lists mean every principal.
    if not state.get("active", False):
        return False
    if principal.id in state.get("exclude_users", []):
        return False
    if set(principal.groups) & set(state.get("exclude_groups", [])):
        return False
    include_users = state.get("include_users", [])
    include_groups = state.get("include_groups", [])
    if not include_users and not include_groups:
        return True
    return principal.id in include_users or bool(set(principal.groups) & set(include_groups))


def _edr_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    if not state.get("active", False):
        return False
    workload = edge.workload
    return workload is None or workload not in state.get("exclusions", [])


def _group_restriction_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    if not state.get("default_deny", False):
        return False
    allowed = state.get("allowed_groups", [])
    if "*" in allowed:
        return False
    return not (set(principal.groups) & set(allowed))


def _firewall_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    # Mirrors scme.modules.core.firewall_effective (roadmap scme #1): an allow
    # rule for the edge's protocol or workload bypasses the firewall.
    if not state.get("active", False):
        return False
    if edge.via in state.get("allow_protocols", []):
        return False
    return edge.workload is None or edge.workload not in state.get("allow_workloads", [])


def _backup_immutability_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    return bool(state.get("immutable", False))


def _application_scopes_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    if not state.get("enforced", False):
        return False
    return principal.id not in state.get("exempted_apps", [])


KIND_EFFECTIVE: dict[str, EffectiveFn] = {
    "mfa_requirement": _mfa_effective,
    "policy_active": _policy_active_effective,
    "edr_policy": _edr_effective,
    "group_restriction": _group_restriction_effective,
    "conditional_access": _conditional_access_effective,
    "firewall": _firewall_effective,
    "backup_immutability": _backup_immutability_effective,
    "application_scopes": _application_scopes_effective,
}


def is_effective(control: Control, principal: Principal, edge: Edge) -> bool:
    fn = KIND_EFFECTIVE.get(control.kind)
    if fn is None:
        raise DriftError(
            f"unknown control kind {control.kind!r}; known kinds: {sorted(KIND_EFFECTIVE)}"
        )
    return bool(fn(control.state, principal, edge))


def _edge_blocked(env: SecurityEnvironment, edge: Edge, principal: Principal) -> bool:
    for cid in edge.requires:
        control = env.control(cid)
        if control is not None and is_effective(control, principal, edge):
            return True
    return False


def open_paths(env: SecurityEnvironment, principal_id: str, resource_id: str) -> list[list[str]]:
    """Simple paths (edge ids) from principal to resource using only unblocked edges."""
    principal = env.principal(principal_id)
    if principal is None:
        raise DriftError(f"unknown principal {principal_id!r}")
    results: list[list[str]] = []

    def walk(current_id: str, path: list[str], visited: set[str]) -> None:
        if len(results) >= MAX_PATHS:
            return
        for edge in [e for e in env.edges if e.from_ == current_id]:
            if edge.to in visited or _edge_blocked(env, edge, principal):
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
    weakened: set[str] = set()
    principal = env.principal(principal_id)
    if principal is None:
        return []
    for eid in path:
        edge = next((e for e in env.edges if e.id == eid), None)
        if edge is None:
            continue
        for cid in edge.requires:
            current = env.control(cid)
            before = baseline.control(cid)
            if current is None or before is None:
                continue
            if is_effective(before, principal, edge) and not is_effective(current, principal, edge):
                weakened.add(cid)
    return sorted(weakened)


def evaluate(env: SecurityEnvironment, baseline: SecurityEnvironment | None = None) -> list[dict[str, Any]]:
    """All protected-resource violations in `env`, as plain dicts.

    With a `baseline`, each violation also lists the controls that were
    effective in the baseline but are ineffective now.
    """
    violations: list[dict[str, Any]] = []
    for resource in env.resources:
        if resource.protection != "required":
            continue
        for principal in env.principals:
            if set(principal.groups) & set(resource.admin_groups):
                continue
            for path in open_paths(env, principal.id, resource.id):
                entry: dict[str, Any] = {
                    "resource": resource.id,
                    "principal": principal.id,
                    "path": path,
                }
                if baseline is not None:
                    weakened = _weakened(env, baseline, principal.id, path)
                    if weakened:
                        entry["weakened_controls"] = weakened
                violations.append(entry)
    return violations