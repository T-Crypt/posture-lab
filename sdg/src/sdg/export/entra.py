"""Build a SecurityEnvironment baseline from Entra exports (adr/0007).

Inputs are the two documents `sdg entra-fetch-ca` and
`sdg entra-fetch-group-members` produce. The mapping:

- One Conditional Access policy becomes one `conditional_access` control.
  Entra's `state` maps to `active` (only "enabled" enforces;
  "enabledForReportingButNotEnforced" and "disabled" do not). Condition
  lists map to the kind's include/exclude state keys. Condition entries
  may be {"id": ...} objects or bare strings; both normalize to ids.
- Covered applications become protected resources: `app-<id>` per explicit
  application, or one `ca-all-apps` resource for a policy scoped to all
  applications.
- Group scope is expanded to leaf users through the fetched membership
  map (nested groups recurse; a member id that is itself a key in the
  membership map is a group, anything else is a leaf).
- One edge per (user, policy) pair to each resource the policy covers,
  requiring that policy's control. Users excluded at build time get no
  edge, so the baseline reflects today's intentional exclusions; later
  membership changes are drift the replay evaluates.
- A policy with empty include lists covers every known user (Entra
  semantics), so it gets edges to all known users.

Report-only policies produce active=false controls and open edges on
purpose: the baseline then doubles as an inventory of reachability that
is not enforced today.

Pure functions throughout; validation and writing are the CLI's job.
"""

from __future__ import annotations

from typing import Any

CONTROL_CLASS = "identity"
CONTROL_KIND = "conditional_access"
ALL_APPS_RESOURCE = "ca-all-apps"


class BuilderError(ValueError):
    """Raised when an export document cannot be built into an environment."""


def _ids(value: Any) -> list[str]:
    """Normalize a Graph condition list: {"id": ...} objects or bare strings."""
    out: list[str] = []
    for item in value or []:
        if isinstance(item, dict):
            ident = item.get("id")
            if isinstance(ident, str) and ident:
                out.append(ident)
        elif isinstance(item, str) and item:
            out.append(item)
    return out


def _policy_conditions(policy: dict[str, Any]) -> dict[str, Any]:
    conditions = policy.get("conditions")
    if conditions is None:
        return {}
    if not isinstance(conditions, dict):
        raise BuilderError(f"policy {policy.get('id')!r}: conditions must be an object")
    return conditions


def referenced_groups(ca_policies: list[dict[str, Any]]) -> list[str]:
    """Every group id referenced by any policy's include or exclude lists."""
    groups: set[str] = set()
    for policy in ca_policies:
        users = _policy_conditions(policy).get("users") or {}
        groups.update(_ids(users.get("includeGroups")))
        groups.update(_ids(users.get("excludeGroups")))
    return sorted(groups)


def _leaf_users(group_members: dict[str, list[str]], group_id: str) -> set[str]:
    """Leaf members of a group, recursing through nested group members.

    A member id is treated as a group only when it is itself a key in
    group_members (its members were fetched). Everything else is a leaf
    user. Cycles are cut by the visiting set.
    """

    def walk(current: str, visiting: frozenset[str]) -> set[str]:
        if current in visiting:
            return set()
        visiting = visiting | {current}
        leaves: set[str] = set()
        for member in group_members.get(current, []):
            if member in group_members:
                leaves.update(walk(member, visiting))
            else:
                leaves.add(member)
        return leaves

    return walk(group_id, frozenset())


def _scope(policy: dict[str, Any]) -> tuple[dict[str, list[str]], list[str], list[str], list[str]]:
    users = _policy_conditions(policy).get("users") or {}
    return (
        _ids(users.get("includeUsers")),
        _ids(users.get("includeGroups")),
        _ids(users.get("excludeUsers")),
        _ids(users.get("excludeGroups")),
    )


def build_environment(
    ca_policies: list[dict[str, Any]],
    group_members: dict[str, list[str]],
    *,
    name: str = "tenant-lab",
    provider: str = "entra",
) -> dict[str, Any]:
    """Build a SecurityEnvironment IR dict from CA policies and memberships.

    `ca_policies` is the list of policy objects (a Graph `value` array or a
    bare list). `group_members` maps group id to direct member ids; nested
    groups must appear as their own keys (the fetch command guarantees it).
    """
    # Per-policy analysis first: known users, then edges, so an all-users
    # policy sees every user referenced anywhere in the export.
    analyses: list[dict[str, Any]] = []
    known_users: set[str] = set()
    for policy in sorted(ca_policies, key=lambda p: str(p.get("id"))):
        pid = policy.get("id")
        if not isinstance(pid, str) or not pid:
            raise BuilderError("policy without an id in the export")
        include_users, include_groups, exclude_users, exclude_groups = _scope(policy)
        in_scope = set(include_users)
        for group in include_groups:
            in_scope |= _leaf_users(group_members, group)
        excluded = set(exclude_users)
        for group in exclude_groups:
            excluded |= _leaf_users(group_members, group)
        known_users |= in_scope | excluded
        analyses.append(
            {
                "policy": policy,
                "id": pid,
                "include_users": include_users,
                "include_groups": include_groups,
                "exclude_users": exclude_users,
                "exclude_groups": exclude_groups,
                "in_scope": in_scope,
                "excluded": excluded,
            }
        )

    controls: list[dict[str, Any]] = []
    resources: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for analysis in analyses:
        policy = analysis["policy"]
        pid = analysis["id"]
        control_id = f"ca-policy-{pid}"
        state: dict[str, Any] = {"active": policy.get("state") == "enabled"}
        if analysis["include_users"]:
            state["include_users"] = analysis["include_users"]
        if analysis["include_groups"]:
            state["include_groups"] = analysis["include_groups"]
        if analysis["exclude_users"]:
            state["exclude_users"] = analysis["exclude_users"]
        if analysis["exclude_groups"]:
            state["exclude_groups"] = analysis["exclude_groups"]
        controls.append({"id": control_id, "class": CONTROL_CLASS, "kind": CONTROL_KIND, "state": state})

        applications = _ids((_policy_conditions(policy).get("applications") or {}).get("includeApplications"))
        targets = [f"app-{app}" for app in applications] if applications else [ALL_APPS_RESOURCE]
        for target in targets:
            resources.setdefault(
                target, {"id": target, "type": "application", "protection": "required", "admin_groups": []}
            )

        # Empty include lists mean every principal (Entra semantics); the
        # known-user set is every user referenced anywhere in the export.
        if analysis["include_users"] or analysis["include_groups"]:
            covered = analysis["in_scope"] - analysis["excluded"]
        else:
            covered = known_users - analysis["excluded"]
        for user in sorted(covered):
            for target in targets:
                edges.append(
                    {
                        "id": f"e-{user}-{pid}",
                        "from": user,
                        "to": target,
                        "via": CONTROL_KIND,
                        "requires": [control_id],
                    }
                )

    # Effective groups per user: a user belongs to every fetched group whose
    # leaf closure contains them, nesting included. This is what replay's
    # include/exclude matching evaluates against.
    groups_of_user: dict[str, set[str]] = {}
    for group in group_members:
        for user in _leaf_users(group_members, group):
            groups_of_user.setdefault(user, set()).add(group)

    principals = [
        {"id": user, "type": "user", "groups": sorted(groups_of_user.get(user, set()))}
        for user in sorted(known_users)
    ]

    return {
        "apiVersion": "posture/v0",
        "kind": "SecurityEnvironment",
        "meta": {"name": name, "provider": provider},
        "principals": principals,
        "resources": [resources[key] for key in sorted(resources)],
        "controls": controls,
        "edges": edges,
    }