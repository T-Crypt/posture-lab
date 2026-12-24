"""People and reachability as mutation targets (adr/0004).

Scenario: a control change grants the contractors group RMM access, a
membership change puts the intern in that group, and separately an unguarded
migration edge appears. Only the first two together break the invariant; the
edge breaks it alone.
"""

from pathlib import Path

import pytest

from scme.cli import main
from scme.evaluator import evaluate
from scme.minimize import minimize
from scme.model import ModelError, SecurityEnvironment
from scme.modules import RegistryError
from scme.mutations import Mutation, apply_mutations, load_mutations

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV = EXAMPLES / "membership.env.json"
MUTATIONS = EXAMPLES / "membership.mutations.json"


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(ENV)


def example_mutations():
    return {m.id: m for m in load_mutations(MUTATIONS)}


def test_membership_baseline_is_clean():
    assert evaluate(baseline()) == []


def test_group_grant_alone_is_clean():
    env = apply_mutations(baseline(), [example_mutations()["g1"]])
    assert evaluate(env) == []


def test_membership_add_alone_is_clean():
    env = apply_mutations(baseline(), [example_mutations()["g2"]])
    assert evaluate(env) == []


def test_group_grant_plus_membership_breaks_together():
    muts = example_mutations()
    env = apply_mutations(baseline(), [muts["g1"], muts["g2"]])
    violations = evaluate(env)
    assert len(violations) == 1
    assert violations[0].resource == "mgmt-rmm"
    assert violations[0].principal == "temp-intern"
    assert violations[0].path == ["e-intern-rmm"]


def test_unguarded_edge_breaks_alone():
    env = apply_mutations(baseline(), [example_mutations()["g3"]])
    violations = evaluate(env)
    assert len(violations) == 1
    assert violations[0].principal == "svc-legacy"
    assert violations[0].path == ["e-legacy-migration"]


def test_full_set_produces_both_violations():
    muts = example_mutations()
    env = apply_mutations(baseline(), [muts[k] for k in ("g1", "g2", "g3", "g4")])
    assert len(evaluate(env)) == 2


def test_membership_path_reports_weakened_control():
    muts = example_mutations()
    env = apply_mutations(baseline(), [muts["g1"], muts["g2"]])
    violations = evaluate(env, baseline=baseline())
    assert violations[0].weakened_controls == ["rmm-access"]


def test_minimize_of_membership_pair_keeps_both():
    muts = example_mutations()
    minimal = minimize(baseline(), [muts["g1"], muts["g2"]])
    assert [m.id for m in minimal] == ["g1", "g2"]


def test_add_group_is_pure_and_idempotent():
    env = baseline()
    before = env.to_dict()
    mut = Mutation(target="temp-intern", op="add_group", target_kind="principal", args={"group": "contractors"}, id="t")
    once = apply_mutations(env, [mut])
    twice = apply_mutations(once, [mut])
    assert env.to_dict() == before
    assert once.control("ca-mfa").state is not None  # sanity: clone worked
    assert twice.principal("temp-intern").groups == once.principal("temp-intern").groups
    assert "contractors" in once.principal("temp-intern").groups


def test_remove_group_noops_when_absent():
    mut = Mutation(target="temp-intern", op="remove_group", target_kind="principal", args={"group": "ghosts"}, id="t")
    env = apply_mutations(baseline(), [mut])
    assert env.principal("temp-intern").groups == ["staff"]


def test_unknown_principal_rejected():
    mut = Mutation(target="ghost", op="add_group", target_kind="principal", args={"group": "x"}, id="t")
    with pytest.raises(RegistryError, match="unknown principal"):
        apply_mutations(baseline(), [mut])


def test_unknown_principal_op_lists_registered_ops():
    mut = Mutation(target="temp-intern", op="vaporize", target_kind="principal", id="t")
    with pytest.raises(RegistryError, match="registered ops"):
        apply_mutations(baseline(), [mut])


def test_add_edge_validates_endpoints_and_controls():
    base = Mutation(
        target="e-bad",
        op="add_edge",
        target_kind="edge",
        args={"from": "alice", "to": "nowhere", "via": "x", "requires": []},
        id="t",
    )
    with pytest.raises(ModelError, match="unknown target"):
        apply_mutations(baseline(), [base])
    bad_control = Mutation(
        target="e-bad",
        op="add_edge",
        target_kind="edge",
        args={"from": "alice", "to": "mgmt-rmm", "via": "x", "requires": ["nope"]},
        id="t",
    )
    with pytest.raises(ModelError, match="unknown required control"):
        apply_mutations(baseline(), [bad_control])


def test_add_edge_rejects_duplicate_id():
    mut = Mutation(
        target="e-intern-rmm",
        op="add_edge",
        target_kind="edge",
        args={"from": "alice", "to": "mgmt-rmm", "via": "x", "requires": []},
        id="t",
    )
    with pytest.raises(RegistryError, match="already exists"):
        apply_mutations(baseline(), [mut])


def test_remove_edge_unknown_id():
    mut = Mutation(target="e-ghost", op="remove_edge", target_kind="edge", id="t")
    with pytest.raises(RegistryError, match="unknown edge"):
        apply_mutations(baseline(), [mut])


def test_remove_edge_drops_the_path():
    muts = example_mutations()
    with_edge = apply_mutations(baseline(), [muts["g3"]])
    assert len(evaluate(with_edge)) == 1
    without = apply_mutations(with_edge, [Mutation(target="e-legacy-migration", op="remove_edge", target_kind="edge", id="t")])
    assert evaluate(without) == []


def test_mutation_requires_a_target():
    with pytest.raises(RegistryError, match="one of 'control'"):
        Mutation.from_dict({"op": "disable"}, 1)


def test_cli_mutate_membership_example(capsys):
    code = main(
        [
            "mutate",
            "--env",
            str(ENV),
            "--mutations",
            str(MUTATIONS),
            "--json",
        ]
    )
    assert code == 1
    import json

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["violations"]) == 2