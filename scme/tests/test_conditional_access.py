"""conditional_access kind: scope semantics and mutation ops (adr/0007)."""

from pathlib import Path

import pytest

from scme.model import SecurityEnvironment
from scme.modules.core import conditional_access_effective
from scme.mutations import Mutation, apply_mutations, load_mutations

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV = EXAMPLES / "ca.env.json"
MUTATIONS = EXAMPLES / "ca.mutations.json"


def _principal(pid: str, groups: list[str] | None = None):
    from scme.model import Principal

    return Principal(id=pid, type="user", groups=list(groups or []))


def _edge():
    from scme.model import Edge

    return Edge(id="e1", from_="p", to="r", via="conditional_access", requires=[])


def _control(state: dict):
    from scme.model import Control

    return Control(id="c", control_class="identity", kind="conditional_access", state=state)


def test_inactive_policy_never_effective():
    assert not conditional_access_effective({"active": False}, _principal("a"), _edge())


def test_empty_include_lists_cover_everyone():
    state = {"active": True}
    assert conditional_access_effective(state, _principal("a"), _edge())
    assert conditional_access_effective(state, _principal("b", ["x"]), _edge())


def test_include_group_membership():
    state = {"active": True, "include_groups": ["staff"]}
    assert conditional_access_effective(state, _principal("a", ["staff"]), _edge())
    assert not conditional_access_effective(state, _principal("a", ["other"]), _edge())


def test_include_user_id():
    state = {"active": True, "include_users": ["erin"]}
    assert conditional_access_effective(state, _principal("erin"), _edge())
    assert not conditional_access_effective(state, _principal("someone"), _edge())


def test_include_lists_combine_with_or():
    state = {"active": True, "include_users": ["erin"], "include_groups": ["staff"]}
    assert conditional_access_effective(state, _principal("erin"), _edge())
    assert conditional_access_effective(state, _principal("a", ["staff"]), _edge())
    assert not conditional_access_effective(state, _principal("a", ["other"]), _edge())


def test_exclude_user_beats_include():
    state = {"active": True, "include_groups": ["staff"], "exclude_users": ["alice"]}
    assert not conditional_access_effective(state, _principal("alice", ["staff"]), _edge())
    assert conditional_access_effective(state, _principal("bob", ["staff"]), _edge())


def test_exclude_group_beats_include():
    state = {"active": True, "include_users": ["alice"], "exclude_groups": ["staff"]}
    assert not conditional_access_effective(state, _principal("alice", ["staff"]), _edge())
    assert conditional_access_effective(state, _principal("alice", []), _edge())


def test_example_fixture_baseline_is_clean():
    from scme.evaluator import evaluate

    env = SecurityEnvironment.load(ENV)
    assert evaluate(env) == []


def test_disable_and_exclusion_ops():
    env = SecurityEnvironment.load(ENV)
    mutations = {m.id: m for m in load_mutations(MUTATIONS)}

    disabled = apply_mutations(env, [mutations["c1"]])
    assert disabled.control("ca-mfa").state["active"] is False
    # The input environment is untouched.
    assert env.control("ca-mfa").state["active"] is True

    excluded = apply_mutations(env, [Mutation(target="ca-mfa", op="add_excluded_group",
                                              args={"group": "staff"}, id="x1")])
    control = excluded.control("ca-mfa")
    assert control.state["exclude_groups"] == ["staff"]
    assert control.state["include_groups"] == ["staff"]  # include list untouched

    user_excluded = apply_mutations(env, [Mutation(target="ca-global", op="add_excluded_user",
                                                   args={"user": "dave"}, id="x2")])
    assert user_excluded.control("ca-global").state["exclude_users"] == ["dave"]


def test_exclusion_ops_require_arguments():
    with pytest.raises(Exception, match="requires argument"):
        apply_mutations(
            SecurityEnvironment.load(ENV),
            [Mutation(target="ca-mfa", op="add_excluded_group", args={}, id="x3")],
        )