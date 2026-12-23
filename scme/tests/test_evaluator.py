"""Evaluator semantics, pinned by the cross-track conformance cases."""

import json
from pathlib import Path

from scme.evaluator import evaluate, open_paths, report
from scme.model import SecurityEnvironment
from scme.mutations import Mutation, apply_mutations, load_mutations

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CONFORMANCE = (
    Path(__file__).resolve().parents[2] / "schema" / "conformance" / "v0" / "evaluator-cases.json"
)


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(EXAMPLES / "baseline.env.json")


def example_mutations():
    return {m.id: m for m in load_mutations(EXAMPLES / "mutations.json")}


def conformance_cases() -> list[dict]:
    data = json.loads(CONFORMANCE.read_text(encoding="utf-8"))
    return data["cases"]


def test_baseline_is_clean():
    assert evaluate(baseline()) == []
    assert report(baseline())["ok"] is True


def test_conformance_cases_hold():
    for case in conformance_cases():
        env = SecurityEnvironment.from_dict(case["env"])
        violations = evaluate(env)
        assert len(violations) == case["expected_violations"], case["name"]
        for expected in case.get("expected", []):
            match = [
                v.to_dict()
                for v in violations
                if v.to_dict()["resource"] == expected["resource"]
                and v.to_dict()["principal"] == expected["principal"]
            ]
            assert match, f"{case['name']}: no violation for {expected}"
            assert match[0]["path"] == expected["path"], case["name"]


def test_mutation_engine_agrees_with_conformance_snapshots():
    combos = {case["name"]: case for case in conformance_cases()}
    env = baseline()
    mutated = apply_mutations(env, [example_mutations()["m1"], example_mutations()["m2"]])
    assert mutated.to_dict() == combos["combination-violates"]["env"]


def test_admin_principals_are_skipped():
    env = apply_mutations(baseline(), [example_mutations()["m1"], example_mutations()["m2"]])
    violations = evaluate(env)
    assert {v.principal for v in violations} == {"alice"}


def test_open_paths_respects_blocked_edges():
    env = baseline()
    assert open_paths(env, "alice", "mgmt-rmm") == []
    weakened = apply_mutations(env, [example_mutations()["m1"], example_mutations()["m2"]])
    assert open_paths(weakened, "alice", "mgmt-rmm") == [["e-alice-rmm"]]


def test_weakened_controls_reported_against_baseline():
    env = baseline()
    edr_exclusion = Mutation(
        control="edr-policy", op="add_exclusion", args={"workload": "backup-agent"}, id="gen-edr"
    )
    mutated = apply_mutations(
        env, [example_mutations()["m1"], example_mutations()["m2"], edr_exclusion]
    )
    violations = evaluate(mutated, baseline=env)
    by_resource = {v.resource: v for v in violations}
    assert by_resource["mgmt-rmm"].weakened_controls == ["ca-mfa", "rmm-access"]
    assert by_resource["backup-vault"].weakened_controls == ["edr-policy"]