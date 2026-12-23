"""Core mutation pack: the control kinds and mutation ops used by the examples.

Control kinds answer one question: is this control actively guarding this edge
for this principal? Mutation ops are pure state transforms: they take a
control's state and return a new state.
"""

from __future__ import annotations

from typing import Any

from scme.model import Control, Edge, Principal
from scme.modules import RegistryError, register_kind, register_op

# --- control kinds ---


@register_kind("mfa_requirement")
def mfa_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """MFA guards the edge unless the principal carries an exception."""
    return bool(state.get("enforced", False)) and principal.id not in state.get("exceptions", [])


@register_kind("policy_active")
def policy_active_effective(state: dict[str, Any], principal: Principal, edge: Edge) -> bool:
    """Generic active/inactive policy (CA policy, firewall base, backup isolation)."""
    return bool(state.get("active", False))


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


# --- mutation ops ---

# Which state flag each core kind treats as its primary enforcement switch.
_PRIMARY_FLAG = {
    "mfa_requirement": "enforced",
    "policy_active": "active",
    "edr_policy": "active",
    "group_restriction": "default_deny",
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


@register_op("expand_groups")
def op_expand_groups(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Grant one more group access (group_restriction); '*' opens it to everyone."""
    group = _arg(args, "group", "expand_groups")
    new = dict(state)
    new["allowed_groups"] = list(state.get("allowed_groups", [])) + [group]
    return new


@register_op("set_state")
def op_set_state(state: dict[str, Any], args: dict[str, Any], control: Control) -> dict[str, Any]:
    """Override arbitrary state keys; the escape hatch for custom kinds."""
    overrides = _arg(args, "state", "set_state")
    new = dict(state)
    new.update(overrides)
    return new