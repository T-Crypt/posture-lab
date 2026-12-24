"""Core mutation pack: the control kinds and mutation ops used by the examples.

Control kinds answer one question: is this control actively guarding this edge
for this principal? Control ops are pure state transforms. Principal ops
change group membership and environment ops change reachability edges
(adr/0004).
"""

from __future__ import annotations

from typing import Any

from scme.model import Control, Edge, Principal
from scme.modules import (
    RegistryError,
    register_env_op,
    register_kind,
    register_op,
    register_principal_op,
)

# --- control kinds ---


@register_kind("mfa_requirement")
def mfa_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """MFA guards the edge unless the principal carries an exception."""
    return bool(state.get("enforced", False)) and principal.id not in state.get("exceptions", [])


@register_kind("policy_active")
def policy_active_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """Generic active/inactive policy (CA policy, firewall base, backup isolation)."""
    return bool(state.get("active", False))


@register_kind("conditional_access")
def conditional_access_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """Conditional access policy (adr/0007): active policies protect their scope.

    Scope lives in state, Entra-style:

    - exclude_users / exclude_groups win over everything.
    - Empty include_users and include_groups means every principal.
    - Otherwise the principal must be an included user or a member of an
      included group.
    """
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


@register_kind("edr_policy")
def edr_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """EDR guards the edge unless the edge's workload is excluded."""
    if not state.get("active", False):
        return False
    workload = edge.workload
    return workload is None or workload not in state.get("exclusions", [])


@register_kind("group_restriction")
def group_restriction_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """Default-deny access path: effective for principals outside the allowed groups."""
    if not state.get("default_deny", False):
        return False
    allowed = state.get("allowed_groups", [])
    if "*" in allowed:
        return False
    return not (set(principal.groups) & set(allowed))


@register_kind("firewall")
def firewall_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """Firewall guards an edge unless its traffic is explicitly allowed through.

    An allow rule names a protocol (matched against edge.via) or a workload
    (matched against edge.workload); traffic matching a rule bypasses the
    firewall's inspection, leaving the edge unguarded (roadmap scme #1).
    """
    if not state.get("active", False):
        return False
    if edge.via in state.get("allow_protocols", []):
        return False
    return edge.workload is None or edge.workload not in state.get("allow_workloads", [])


@register_kind("backup_immutability")
def backup_immutability_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """Backup immutability (recovery control): guards the recovery path while the
    backup copy is immutable, so a restored resource cannot diverge from the
    protected snapshot. Depends only on the control's own state; pairs with the
    recovery-independence invariant (roadmap scme #2)."""
    return bool(state.get("immutable", False))


@register_kind("application_scopes")
def application_scopes_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """OAuth app scope enforcement: guards an app's access path while scope
    enforcement is on and the app is not exempted from it. An exempted app
    falls back to its full directory permissions (roadmap scme #1)."""
    if not state.get("enforced", False):
        return False
    return principal.id not in state.get("exempted_apps", [])


# --- mutation ops ---

# Which state flag each core kind treats as its primary enforcement switch.
_PRIMARY_FLAG = {
    "mfa_requirement": "enforced",
    "policy_active": "active",
    "edr_policy": "active",
    "group_restriction": "default_deny",
    "conditional_access": "active",
    "firewall": "active",
    "backup_immutability": "immutable",
    "application_scopes": "enforced",
}


def _arg(args: dict[str, Any], key: str, op: str) -> Any:
    if key not in args:
        raise RegistryError(f"mutation op {op!r} requires argument {key!r}")
    return args[key]


@register_op("disable")
def op_disable(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Switch the kind's primary enforcement flag off."""
    flag = _PRIMARY_FLAG.get(control.kind)
    if flag is None:
        raise RegistryError(f"kind {control.kind!r} has no primary enforcement flag")
    new = dict(state)
    new[flag] = False
    return new


@register_op("add_exception")
def op_add_exception(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Exempt one principal from the control (mfa_requirement)."""
    principal = _arg(args, "principal", "add_exception")
    new = dict(state)
    new["exceptions"] = list(state.get("exceptions", [])) + [principal]
    return new


@register_op("add_exclusion")
def op_add_exclusion(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Exclude one workload from the control (edr_policy)."""
    workload = _arg(args, "workload", "add_exclusion")
    new = dict(state)
    new["exclusions"] = list(state.get("exclusions", [])) + [workload]
    return new


@register_op("add_excluded_user")
def op_add_excluded_user(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Exclude one user from a conditional_access policy's scope."""
    user = _arg(args, "user", "add_excluded_user")
    new = dict(state)
    new["exclude_users"] = list(state.get("exclude_users", [])) + [user]
    return new


@register_op("add_excluded_group")
def op_add_excluded_group(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Exclude one group from a conditional_access policy's scope."""
    group = _arg(args, "group", "add_excluded_group")
    new = dict(state)
    new["exclude_groups"] = list(state.get("exclude_groups", [])) + [group]
    return new


@register_op("expand_groups")
def op_expand_groups(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Grant one more group access (group_restriction); '*' opens it to everyone."""
    group = _arg(args, "group", "expand_groups")
    new = dict(state)
    new["allowed_groups"] = list(state.get("allowed_groups", [])) + [group]
    return new


@register_op("add_allow_protocol")
def op_add_allow_protocol(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Allow one protocol through the firewall (firewall); opens edges via it."""
    protocol = _arg(args, "protocol", "add_allow_protocol")
    new = dict(state)
    new["allow_protocols"] = list(state.get("allow_protocols", [])) + [protocol]
    return new


@register_op("add_allow_workload")
def op_add_allow_workload(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Allow one workload through the firewall (firewall); opens edges carrying it."""
    workload = _arg(args, "workload", "add_allow_workload")
    new = dict(state)
    new["allow_workloads"] = list(state.get("allow_workloads", [])) + [workload]
    return new


@register_op("add_scope_exemption")
def op_add_scope_exemption(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Exempt one app from scope enforcement (application_scopes)."""
    app = _arg(args, "app", "add_scope_exemption")
    new = dict(state)
    new["exempted_apps"] = list(state.get("exempted_apps", [])) + [app]
    return new


@register_op("set_state")
def op_set_state(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Override arbitrary state keys; the escape hatch for custom kinds."""
    overrides = _arg(args, "state", "set_state")
    new = dict(state)
    new.update(overrides)
    return new


@register_op("replace_state")
def op_replace_state(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Replace the control's entire state with an exact value (no merge).

    The counterpart to sdg's whole-state replace in drift replay: the result is
    exactly the given state, dropping any key the previous state had that the new
    state does not. Use set_state to override individual keys instead.
    """
    return dict(_arg(args, "state", "replace_state"))


# --- mutation ops: principals and environment (adr/0004) ---


@register_principal_op("add_group")
def principal_add_group(principal: Principal, args: dict[str, Any]) -> None:
    """Add one group membership; idempotent."""
    group = _arg(args, "group", "add_group")
    if group not in principal.groups:
        principal.groups.append(group)


@register_principal_op("remove_group")
def principal_remove_group(principal: Principal, args: dict[str, Any]) -> None:
    """Remove one group membership; no-op when absent."""
    group = _arg(args, "group", "remove_group")
    principal.groups = [g for g in principal.groups if g != group]


@register_env_op("add_edge")
def env_add_edge(env: Any, target: str | None, args: dict[str, Any]) -> None:
    """Add a reachability edge; `args` carries from/to/via/requires/workload/id."""
    eid = args.get("id") or target or f"edge-added-{len(env.edges)}"
    if env.edge(eid) is not None:
        raise RegistryError(f"add_edge: edge id {eid!r} already exists")
    env.edges.append(
        Edge(
            id=eid,
            from_=_arg(args, "from", "add_edge"),
            to=_arg(args, "to", "add_edge"),
            via=_arg(args, "via", "add_edge"),
            requires=list(args.get("requires", [])),
            workload=args.get("workload"),
        )
    )


@register_env_op("remove_edge")
def env_remove_edge(env: Any, target: str | None, args: dict[str, Any]) -> None:
    """Remove a reachability edge by target id."""
    if target is None:
        raise RegistryError("remove_edge: mutation needs an edge target id")
    edge = env.edge(target)
    if edge is None:
        raise RegistryError(f"remove_edge: unknown edge {target!r}")
    env.edges.remove(edge)
