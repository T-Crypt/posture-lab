"""Baseline builder: CA policies + memberships into a valid, evaluable IR."""

import json

import pytest

from sdg.export.entra import BuilderError, build_environment, referenced_groups
from sdg.model import SecurityEnvironment


def _policy(pid, state="enabled", include_groups=None, exclude_users=None,
            include_users=None, apps=None):
    users: dict = {}
    if include_groups:
        users["includeGroups"] = include_groups
    if exclude_users:
        users["excludeUsers"] = exclude_users
    if include_users:
        users["includeUsers"] = include_users
    conditions: dict = {"users": users}
    if apps:
        conditions["applications"] = {"includeApplications": apps}
    return {"id": pid, "state": state, "conditions": conditions}


def _ids(items):
    return [{"id": i} for i in items]


def test_referenced_groups_covers_include_and_exclude():
    policies = [
        _policy("p1", include_groups=_ids(["g-in"]), exclude_users=["u-ex"]),
        _policy("p2", include_groups=_ids(["g-in", "g-ex"])),
    ]
    assert referenced_groups(policies) == ["g-ex", "g-in"]


def test_build_maps_policies_to_controls_resources_edges():
    policies = [
        {
            "id": "p1",
            "state": "enabled",
            "conditions": {
                "users": {"includeGroups": _ids(["g-staff"])},
                "applications": {"includeApplications": _ids(["app-1"])},
            },
        }
    ]
    members = {"g-staff": ["u1", "u2"]}
    env_dict = build_environment(policies, members)
    env = SecurityEnvironment.from_dict(env_dict)
    env.validate()

    assert len(env.controls) == 1
    control = env.controls[0]
    assert control.id == "ca-policy-p1"
    assert control.kind == "conditional_access"
    assert control.state == {"active": True, "include_groups": ["g-staff"]}

    assert [r.id for r in env.resources] == ["app-app-1"]
    assert env.resources[0].protection == "required"

    assert sorted(p.id for p in env.principals) == ["u1", "u2"]
    assert sorted(e.id for e in env.edges) == ["e-u1-p1", "e-u2-p1"]
    assert env.edges[0].requires == ["ca-policy-p1"]

    # Baseline evaluates clean: every edge is guarded for its user.
    from sdg.evaluate import evaluate

    assert evaluate(env) == []


def test_report_only_policy_is_inactive_and_opens_its_edges():
    policies = [_policy("p1", state="enabledForReportingButNotEnforced", apps=_ids(["app-1"]))]
    env = SecurityEnvironment.from_dict(build_environment(policies, {}))
    control = env.controls[0]
    assert control.state == {"active": False}
    # All-users policy with no known users: no edges, still clean.
    from sdg.evaluate import evaluate

    assert evaluate(env) == []


def test_exclusions_remove_edges_at_build_time():
    policies = [
        _policy(
            "p1",
            include_groups=_ids(["g-staff"]),
            exclude_users=["u2"],
            apps=_ids(["app-1"]),
        )
    ]
    members = {"g-staff": ["u1", "u2"]}
    env = SecurityEnvironment.from_dict(build_environment(policies, members))
    # u2 is excluded: no edge, so no baseline violation from them.
    assert sorted(e.from_ for e in env.edges) == ["u1"]
    from sdg.evaluate import evaluate

    assert evaluate(env) == []


def test_nested_groups_expand_to_leaf_users():
    policies = [_policy("p1", include_groups=_ids(["g-outer"]), apps=_ids(["app-1"]))]
    members = {"g-outer": ["g-inner", "u1"], "g-inner": ["u2"]}
    env = SecurityEnvironment.from_dict(build_environment(policies, members))
    assert sorted(p.id for p in env.principals) == ["u1", "u2"]
    # u1 is directly in g-outer only; u2 is in g-inner and, through the
    # nesting, effectively in g-outer too. That closure is what replay's
    # include/exclude matching evaluates against.
    groups = {p.id: p.groups for p in env.principals}
    assert groups["u1"] == ["g-outer"]
    assert groups["u2"] == ["g-inner", "g-outer"]


def test_nested_group_cycles_do_not_hang():
    policies = [_policy("p1", include_groups=_ids(["g-a"]), apps=_ids(["app-1"]))]
    members = {"g-a": ["g-b"], "g-b": ["g-a", "u1"]}
    env = SecurityEnvironment.from_dict(build_environment(policies, members))
    assert [p.id for p in env.principals] == ["u1"]


def test_all_users_policy_covers_every_known_user():
    policies = [
        _policy("p1", include_groups=_ids(["g-staff"]), apps=_ids(["app-1"])),
        _policy("p2", apps=_ids(["app-2"])),  # no user scope: everyone
    ]
    members = {"g-staff": ["u1"]}
    env = SecurityEnvironment.from_dict(build_environment(policies, members))
    # p2 covers every known user (u1) against app-2.
    assert {e.id for e in env.edges} == {"e-u1-p1", "e-u1-p2"}
    assert {r.id for r in env.resources} == {"app-app-1", "app-app-2"}


def test_all_apps_policy_uses_the_synthetic_resource():
    policies = [_policy("p1", include_users=_ids(["u1"]))]
    env = SecurityEnvironment.from_dict(build_environment(policies, {}))
    assert [r.id for r in env.resources] == ["ca-all-apps"]
    assert [e.id for e in env.edges] == ["e-u1-p1"]


def test_policy_without_id_raises():
    with pytest.raises(BuilderError, match="without an id"):
        build_environment([{"state": "enabled"}], {})


def test_condition_entry_shapes_normalize():
    # Bare strings and {"id": ...} objects both normalize to ids.
    policies = [
        {
            "id": "p1",
            "state": "enabled",
            "conditions": {
                "users": {"includeGroups": ["g-plain"], "includeUsers": [{"id": "u-obj"}]},
                "applications": {"includeApplications": ["app-str"]},
            },
        }
    ]
    env = SecurityEnvironment.from_dict(build_environment(policies, {}))
    control = env.controls[0]
    assert control.state["include_groups"] == ["g-plain"]
    assert control.state["include_users"] == ["u-obj"]
    assert [e.id for e in env.edges] == ["e-u-obj-p1"]


def test_builtin_output_is_deterministic():
    policies = [_policy("pb", include_groups=_ids(["g2"])), _policy("pa", include_groups=_ids(["g1"]))]
    members = {"g1": ["u-b"], "g2": ["u-a"]}
    first = json.dumps(build_environment(policies, members), sort_keys=True)
    second = json.dumps(build_environment(policies, members), sort_keys=True)
    assert first == second