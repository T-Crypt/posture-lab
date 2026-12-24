"""Mutation application: purity, per-op behavior, and error handling."""

from pathlib import Path

import pytest

from scme.model import SecurityEnvironment
from scme.modules import RegistryError
from scme.mutations import Mutation, apply_mutations, load_mutations

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(EXAMPLES / "baseline.env.json")


def mutation(target: str, op: str, args: dict | None = None, mid: str = "t1") -> Mutation:
    return Mutation(target=target, op=op, args=args or {}, id=mid)


def test_apply_is_pure():
    env = baseline()
    before = env.to_dict()
    apply_mutations(env, [mutation("ca-mfa", "add_exception", {"principal": "alice"})])
    assert env.to_dict() == before


def test_add_exception_exempts_principal():
    env = apply_mutations(baseline(), [mutation("ca-mfa", "add_exception", {"principal": "alice"})])
    control = env.control("ca-mfa")
    assert control is not None
    assert control.state["exceptions"] == ["alice"]
    assert control.state["enforced"] is True


def test_expand_groups_opens_restriction():
    env = apply_mutations(baseline(), [mutation("rmm-access", "expand_groups", {"group": "contractors"})])
    control = env.control("rmm-access")
    assert control is not None
    assert control.state["allowed_groups"] == ["it-admins", "contractors"]


def test_disable_flips_primary_flag_per_kind():
    env = apply_mutations(
        baseline(),
        [
            mutation("ca-mfa", "disable", mid="a"),
            mutation("edr-policy", "disable", mid="b"),
            mutation("rmm-access", "disable", mid="c"),
        ],
    )
    assert env.control("ca-mfa").state["enforced"] is False  # type: ignore[union-attr]
    assert env.control("edr-policy").state["active"] is False  # type: ignore[union-attr]
    assert env.control("rmm-access").state["default_deny"] is False  # type: ignore[union-attr]


def test_set_state_overrides_arbitrary_keys():
    env = apply_mutations(baseline(), [mutation("backup-isolation", "set_state", {"state": {"active": False, "extra": 1}})])
    assert env.control("backup-isolation").state == {"active": False, "extra": 1}  # type: ignore[union-attr]


def test_replace_state_drops_keys_set_state_would_keep():
    # set_state merges, so a key absent from the override survives; replace_state
    # sets the state exactly and drops it. This is the drift-replay counterpart of
    # sdg's whole-state replace (adr/0008): the result is exactly the new state.
    seeded = [mutation("backup-isolation", "replace_state", {"state": {"active": True, "extra": 1}}, mid="seed")]
    merged = apply_mutations(
        baseline(), seeded + [mutation("backup-isolation", "set_state", {"state": {"active": False}}, mid="m")]
    )
    replaced = apply_mutations(
        baseline(), seeded + [mutation("backup-isolation", "replace_state", {"state": {"active": False}}, mid="m")]
    )
    assert merged.control("backup-isolation").state == {"active": False, "extra": 1}  # type: ignore[union-attr]
    assert replaced.control("backup-isolation").state == {"active": False}  # type: ignore[union-attr]


def test_unknown_op_lists_registered_ops():
    with pytest.raises(RegistryError, match="registered ops"):
        apply_mutations(baseline(), [mutation("ca-mfa", "vaporize")])


def test_unknown_control_rejected():
    with pytest.raises(RegistryError, match="unknown control"):
        apply_mutations(baseline(), [mutation("nope", "disable")])


def test_missing_required_arg_rejected():
    with pytest.raises(RegistryError, match="requires argument"):
        apply_mutations(baseline(), [mutation("ca-mfa", "add_exception")])


def test_load_mutations_assigns_positional_ids(tmp_path):
    path = tmp_path / "muts.json"
    path.write_text('{"mutations": [{"control": "ca-mfa", "op": "disable"}]}')
    mutations = load_mutations(path)
    assert [m.id for m in mutations] == ["m1"]


def test_load_example_mutations():
    mutations = load_mutations(EXAMPLES / "mutations.json")
    assert [m.id for m in mutations] == ["m1", "m2", "m3", "m4"]
    assert mutations[0].op == "add_exception"
    assert mutations[2].args["principal"] == "svc-legacy"
    assert mutations[3].op == "add_exclusion"