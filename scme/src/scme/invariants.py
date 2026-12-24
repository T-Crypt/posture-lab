"""Pluggable posture invariants.

v0 shipped a single invariant (protected_resources) hardcoded into the
evaluator. This module generalizes it: an invariant is a pure function
(env, baseline) -> list[Finding], registered by name. `scme invariants` runs
the whole suite; each invariant is independently testable and reportable, and
new ones drop in without touching the evaluator.

Invariants shipped:

- protected_resources: for every resource with protection=required, no
  principal outside its admin_groups may have an open path to it. The v0
  invariant; delegates to evaluator.evaluate so the two never drift.
- admin_reachability: every required resource that declares admin_groups must
  be reachable by at least one of its admins. A locked-out admin is an
  operability/recovery finding (the complement of protected_resources).
- separation_of_duties: for every protected resource, no principal may hold
  both an approval-gated open path (one using an edge guarded by a
  workflow-class control) and an execution-gated open path (one using an edge
  guarded by a non-workflow or unguarded control). Approval and execution
  must be disjoint.
- least_privilege: a principal's reachable permissions (the union of `grants`
  over unblocked traversals) must not exceed the permissions it holds
  (`Principal.permissions`). Holding a permission no path grants is a stale
  entitlement; reaching a permission it does not hold is shadow access. Only
  principals that declare permissions are audited, so environments without
  permission data are unaffected.
- recovery_independence: a resource that declares `backup_of` must have its
  recovery edges (edges reaching it) guarded by at least one control the
  primary's edges do not require. A recovery edge guarded only by controls the
  primary also requires depends entirely on the primary: weakening them to
  reach the primary also opens recovery. Environments without `backup_of`
  links are unaffected.

Findings are deterministic: resources and principals are visited in file
order and set-valued output is sorted.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from scme.evaluator import _edge_blocked, _edges_from, evaluate, open_paths
from scme.model import SecurityEnvironment
from scme.modules import RegistryError


@dataclass
class Finding:
    """One invariant violation. `invariant` names the check; `detail` explains."""

    invariant: str
    detail: str
    principal: str | None = None
    resource: str | None = None
    path: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"invariant": self.invariant, "detail": self.detail}
        if self.principal is not None:
            out["principal"] = self.principal
        if self.resource is not None:
            out["resource"] = self.resource
        if self.path:
            out["path"] = list(self.path)
        out.update(self.extra)
        return out


InvariantFn = Callable[[SecurityEnvironment, "SecurityEnvironment | None"], list[Finding]]

INVARIANTS: dict[str, InvariantFn] = {}


def invariant(name: str) -> Callable[[InvariantFn], InvariantFn]:
    """Register an invariant function under `name`."""

    def register(fn: InvariantFn) -> InvariantFn:
        INVARIANTS[name] = fn
        return fn

    return register


def check_invariants(
    env: SecurityEnvironment,
    baseline: SecurityEnvironment | None = None,
    names: list[str] | None = None,
) -> list[Finding]:
    """Run the named invariants (default: all registered) and collect findings."""
    selected = names if names is not None else sorted(INVARIANTS)
    findings: list[Finding] = []
    for name in selected:
        fn = INVARIANTS.get(name)
        if fn is None:
            raise RegistryError(
                f"unknown invariant {name!r}; registered invariants: {sorted(INVARIANTS)}"
            )
        findings.extend(fn(env, baseline))
    return findings


def report_invariants(
    env: SecurityEnvironment,
    baseline: SecurityEnvironment | None = None,
    names: list[str] | None = None,
) -> dict[str, Any]:
    """Machine-readable invariant report, stable for diffing."""
    findings = check_invariants(env, baseline, names)
    by_invariant: dict[str, int] = {}
    for f in findings:
        by_invariant[f.invariant] = by_invariant.get(f.invariant, 0) + 1
    return {
        "ok": not findings,
        "environment": env.meta.get("name"),
        "invariants_run": names if names is not None else sorted(INVARIANTS),
        "findings": [f.to_dict() for f in findings],
        "counts_by_invariant": by_invariant,
    }


# --- invariants ---


@invariant("protected_resources")
def _protected_resources(
    env: SecurityEnvironment, baseline: SecurityEnvironment | None
) -> list[Finding]:
    findings: list[Finding] = []
    for v in evaluate(env, baseline):
        extra: dict[str, Any] = {}
        if v.weakened_controls:
            extra["weakened_controls"] = list(v.weakened_controls)
        findings.append(
            Finding(
                invariant="protected_resources",
                detail=f"{v.principal} reaches protected resource {v.resource}",
                principal=v.principal,
                resource=v.resource,
                path=v.path,
                extra=extra,
            )
        )
    return findings


def _is_admin(env: SecurityEnvironment, principal_id: str, resource) -> bool:
    principal = env.principal(principal_id)
    if principal is None:
        return False
    return bool(set(principal.groups) & set(resource.admin_groups))


@invariant("admin_reachability")
def _admin_reachability(
    env: SecurityEnvironment, baseline: SecurityEnvironment | None
) -> list[Finding]:
    findings: list[Finding] = []
    for resource in env.resources:
        if resource.protection != "required" or not resource.admin_groups:
            continue
        admins = [
            p.id for p in env.principals if set(p.groups) & set(resource.admin_groups)
        ]
        if not admins:
            findings.append(
                Finding(
                    invariant="admin_reachability",
                    detail=(
                        f"resource {resource.id} declares admin_groups "
                        f"{resource.admin_groups} but no principal is a member"
                    ),
                    resource=resource.id,
                )
            )
            continue
        if not any(open_paths(env, aid, resource.id) for aid in admins):
            findings.append(
                Finding(
                    invariant="admin_reachability",
                    detail=(
                        f"no member of {resource.admin_groups} can reach protected "
                        f"resource {resource.id} (admin lockout)"
                    ),
                    resource=resource.id,
                )
            )
    return findings


def _edge_is_approval(env: SecurityEnvironment, edge) -> bool:
    """An edge is approval-gated when it requires at least one workflow-class control."""
    for cid in edge.requires:
        control = env.control(cid)
        if control is not None and control.control_class == "workflow":
            return True
    return False


@invariant("separation_of_duties")
def _separation_of_duties(
    env: SecurityEnvironment, baseline: SecurityEnvironment | None
) -> list[Finding]:
    findings: list[Finding] = []
    for resource in env.resources:
        if resource.protection != "required":
            continue
        approvers: dict[str, list[str]] = {}
        executors: dict[str, list[str]] = {}
        for principal in env.principals:
            if _is_admin(env, principal.id, resource):
                continue
            for path in open_paths(env, principal.id, resource.id):
                has_approval = any(
                    (e := env.edge(eid)) is not None and _edge_is_approval(env, e)
                    for eid in path
                )
                has_execution = any(
                    (e := env.edge(eid)) is None or not _edge_is_approval(env, e)
                    for eid in path
                )
                if has_approval:
                    approvers.setdefault(principal.id, path)
                if has_execution:
                    executors.setdefault(principal.id, path)
        for pid in sorted(set(approvers) & set(executors)):
            findings.append(
                Finding(
                    invariant="separation_of_duties",
                    detail=f"{pid} both approves and executes access to {resource.id}",
                    principal=pid,
                    resource=resource.id,
                    extra={
                        "approval_path": approvers[pid],
                        "execution_path": executors[pid],
                    },
                )
            )
    return findings


def _reachable_grants(env: SecurityEnvironment, principal_id: str) -> set[str]:
    """Union of `grants` over every unblocked traversal reachable from the principal."""
    principal = env.principal(principal_id)
    if principal is None:
        return set()
    grants: set[str] = set()
    visited = {principal_id}
    stack = [principal_id]
    while stack:
        current = stack.pop()
        for edge in _edges_from(env, current):
            if _edge_blocked(env, edge, principal):
                continue
            grants.update(edge.grants)
            if edge.to not in visited:
                visited.add(edge.to)
                stack.append(edge.to)
    return grants


@invariant("least_privilege")
def _least_privilege(
    env: SecurityEnvironment, baseline: SecurityEnvironment | None
) -> list[Finding]:
    findings: list[Finding] = []
    for principal in env.principals:
        held = set(principal.permissions)
        if not held:
            continue  # no declared permissions: nothing to audit for this principal
        reachable = _reachable_grants(env, principal.id)
        for perm in sorted(held - reachable):
            findings.append(
                Finding(
                    invariant="least_privilege",
                    detail=(
                        f"{principal.id} holds permission {perm!r} but no open path "
                        f"grants it (stale entitlement)"
                    ),
                    principal=principal.id,
                    extra={"permission": perm, "kind": "stale"},
                )
            )
        for perm in sorted(reachable - held):
            findings.append(
                Finding(
                    invariant="least_privilege",
                    detail=(
                        f"{principal.id} reaches permission {perm!r} via an open path "
                        f"but does not hold it (shadow access)"
                    ),
                    principal=principal.id,
                    extra={"permission": perm, "kind": "shadow"},
                )
            )
    return findings


@invariant("recovery_independence")
def _recovery_independence(
    env: SecurityEnvironment, baseline: SecurityEnvironment | None
) -> list[Finding]:
    """A backup's recovery path must not be guarded solely by the primary's controls.

    For each resource that declares `backup_of`, every edge reaching the backup
    (a recovery edge) whose required controls are all also required by some edge
    reaching the primary depends entirely on the primary's controls: weakening
    them to reach the primary also opens recovery. A recovery edge with at least
    one backup-specific guard (not required by any primary edge) is independent.
    """
    findings: list[Finding] = []
    for resource in env.resources:
        primary_id = resource.backup_of
        if primary_id is None or primary_id == resource.id:
            continue
        primary_controls: set[str] = set()
        for edge in env.edges:
            if edge.to == primary_id:
                primary_controls.update(edge.requires)
        for edge in env.edges:
            if edge.to != resource.id or not edge.requires:
                continue  # unguarded recovery is protected_resources' concern
            if set(edge.requires) <= primary_controls:
                findings.append(
                    Finding(
                        invariant="recovery_independence",
                        detail=(
                            f"recovery edge {edge.id} to backup {resource.id} is guarded "
                            f"only by controls {sorted(edge.requires)} that also guard "
                            f"primary {primary_id}; recovery is not independent"
                        ),
                        resource=resource.id,
                        extra={
                            "primary": primary_id,
                            "edge": edge.id,
                            "shared_controls": sorted(edge.requires),
                        },
                    )
                )
    return findings