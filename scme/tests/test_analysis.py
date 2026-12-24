"""Minimization and essentiality analysis."""

from pathlib import Path

from scme.essential import essentiality
from scme.minimize import minimize
from scme.model import Control, Edge, Principal, Resource, SecurityEnvironment
from scme.mutations import Mutation, load_mutations

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(EXAMPLES / "baseline.env.json")


def example_mutations():
    return load_mutations(EXAMPLES / "mutations.json")


def test_minimize_drops_redundant_mutation():
    minimal = minimize(baseline(), example_mutations())
    assert [m.id for m in minimal] == ["m1", "m2"]


def test_minimize_of_clean_set_is_empty():
    env = baseline()
    assert minimize(env, example_mutations()[:1]) == []


def test_minimize_preserves_order():
    mutations = example_mutations()
    minimal = minimize(baseline(), mutations)
    order = [m.id for m in mutations]
    kept = [m.id for m in minimal]
    assert order[: len(kept)] == kept or kept == sorted(kept, key=order.index)


def test_essentiality_flags_load_bearing_controls():
    rows = {row["control"]: row for row in essentiality(baseline())}
    assert rows["edr-policy"]["load_bearing"] is True
    assert rows["backup-isolation"]["load_bearing"] is True
    # ca-mfa and rmm-access each still have a partner guarding the RMM path,
    # so neither is load-bearing alone (pairwise behavior is the mutate command).
    assert rows["ca-mfa"]["load_bearing"] is False
    assert rows["rmm-access"]["load_bearing"] is False
    assert all(row["baseline_violations"] == 0 for row in rows.values())


def test_essentiality_reports_kind_without_disable_op():
    from scme.model import Control

    env = baseline()
    env.controls.append(
        Control(id="custom-thing", control_class="workflow", kind="custom_kind", state={})
    )
    rows = {row["control"]: row for row in essentiality(env)}
    assert rows["custom-thing"]["note"] is not None
    assert rows["custom-thing"]["load_bearing"] is None


def _dirty_env() -> SecurityEnvironment:
    """One pre-existing violation: a report-only control guards the only edge."""
    return SecurityEnvironment(
        meta={"name": "dirty-test", "provider": "generic"},
        principals=[Principal(id="u1", type="user", groups=[])],
        resources=[Resource(id="app", type="application", protection="required", admin_groups=[])],
        controls=[
            Control(
                id="c-ro",
                control_class="identity",
                kind="conditional_access",
                state={"active": False},
            ),
            Control(
                id="c-on",
                control_class="identity",
                kind="conditional_access",
                state={"active": True},
            ),
        ],
        edges=[
            Edge(id="e1", from_="u1", to="app", via="conditional_access", requires=["c-ro"]),
            Edge(id="e2", from_="u1", to="app", via="conditional_access", requires=["c-on"]),
        ],
    )


def test_minimize_with_baseline_ignores_preexisting_violations():
    # Baseline carries one violation (report-only c-ro leaves e1 open).
    # Disabling c-ro changes nothing; disabling c-on opens e2, a new violation.
    env = _dirty_env()
    mut_ro = Mutation(target="c-ro", target_kind="control", op="disable", id="disable c-ro")
    mut_on = Mutation(target="c-on", target_kind="control", op="disable", id="disable c-on")

    minimal = minimize(env, [mut_ro, mut_on], baseline=env)
    assert [m.id for m in minimal] == ["disable c-on"]

    # Without a baseline the pre-existing violation makes every subset
    # "violating", so the reduction strips itself to empty - the degenerate
    # case a report-only reachability inventory would hit.
    no_baseline = minimize(env, [mut_ro, mut_on])
    assert no_baseline == []


def test_minimize_with_baseline_of_clean_set_is_empty():
    env = _dirty_env()
    mut_ro = Mutation(target="c-ro", target_kind="control", op="disable", id="disable c-ro")
    # Disabling the already-inactive report-only control opens nothing new.
    assert minimize(env, [mut_ro], baseline=env) == []