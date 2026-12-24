"""Pairwise interaction detection (roadmap scme #3)."""

from pathlib import Path

from scme.cli import main
from scme.model import Control, Edge, Principal, Resource, SecurityEnvironment
from scme.mutations import Mutation, load_mutations
from scme.pairs import pairwise_interactions

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _load(name):
    return SecurityEnvironment.load(EXAMPLES / name)


def test_membership_pack_finds_the_interacting_pair():
    # g1 (control grants contractors RMM) + g2 (intern joins contractors) are
    # each clean alone; together they open the path. g3 breaks on its own.
    env = _load("membership.env.json")
    mutations = load_mutations(EXAMPLES / "membership.mutations.json")
    result = pairwise_interactions(env, mutations, baseline=env)

    assert result["singles"] == ["g3"]
    assert len(result["interacting_pairs"]) == 1
    pair = result["interacting_pairs"][0]
    assert pair["mutations"] == ["g1", "g2"]
    assert pair["both_clean"] is True
    assert len(pair["violations"]) == 1
    assert pair["violations"][0]["principal"] == "temp-intern"
    assert pair["violations"][0]["resource"] == "mgmt-rmm"


def test_disable_set_mode_finds_redundant_pair():
    # In the baseline example ca-mfa and rmm-access each still have a partner
    # guarding the RMM path, so neither is load-bearing alone; disabling both
    # opens alice -> mgmt-rmm. edr-policy and backup-isolation are load-bearing.
    env = _load("baseline.env.json")
    mutations = [
        Mutation(target=c.id, target_kind="control", op="disable", id=f"disable {c.id}")
        for c in sorted(env.controls, key=lambda c: c.id)
    ]
    result = pairwise_interactions(env, mutations, baseline=env)

    assert sorted(result["singles"]) == ["disable backup-isolation", "disable edr-policy"]
    assert len(result["interacting_pairs"]) == 1
    pair = result["interacting_pairs"][0]
    assert pair["mutations"] == ["disable ca-mfa", "disable rmm-access"]
    assert pair["both_clean"] is True
    assert pair["violations"][0]["principal"] == "alice"
    assert pair["violations"][0]["resource"] == "mgmt-rmm"


def test_pairs_without_baseline_counts_preexisting_violations():
    # A report-only control leaves an edge open at baseline. Disabling it is a
    # no-op. With a baseline that no-op opens nothing new (the edge violation is
    # pre-existing and subtracted); without one it looks like a load-bearing
    # single because the pre-existing violation is counted.
    env = SecurityEnvironment(
        meta={"name": "dirty-test", "provider": "generic"},
        principals=[Principal(id="u1", type="user", groups=[])],
        resources=[Resource(id="app", type="application", protection="required", admin_groups=[])],
        controls=[
            Control(id="c-ro", control_class="identity", kind="conditional_access", state={"active": False})
        ],
        edges=[Edge(id="e1", from_="u1", to="app", via="conditional_access", requires=["c-ro"])],
    )
    noop = Mutation(target="c-ro", target_kind="control", op="disable", id="disable c-ro")

    with_baseline = pairwise_interactions(env, [noop], baseline=env)
    assert with_baseline["baseline_violations"] == 1
    assert with_baseline["singles"] == []
    assert with_baseline["interacting_pairs"] == []

    without_baseline = pairwise_interactions(env, [noop])
    assert without_baseline["baseline_violations"] == 0
    assert without_baseline["singles"] == ["disable c-ro"]


def test_loadbearing_member_pair_tagged_not_both_clean():
    # e1 requires only A; e2 requires both A and B. Disabling A alone opens e1
    # (A load-bearing). Disabling B alone opens nothing. Disabling both opens
    # e2 as well - a violation neither opened alone - so the pair is reported
    # with both_clean False (A is load-bearing, B contributes the unique extra).
    def control(cid):
        return Control(id=cid, control_class="identity", kind="conditional_access", state={"active": True})

    env = SecurityEnvironment(
        meta={"name": "pair-test", "provider": "generic"},
        principals=[Principal(id="u1", type="user", groups=[])],
        resources=[Resource(id="app", type="application", protection="required", admin_groups=[])],
        controls=[control("A"), control("B")],
        edges=[
            Edge(id="e1", from_="u1", to="app", via="conditional_access", requires=["A"]),
            Edge(id="e2", from_="u1", to="app", via="conditional_access", requires=["A", "B"]),
        ],
    )
    mut_a = Mutation(target="A", target_kind="control", op="disable", id="disable A")
    mut_b = Mutation(target="B", target_kind="control", op="disable", id="disable B")

    result = pairwise_interactions(env, [mut_a, mut_b], baseline=env)
    assert result["singles"] == ["disable A"]  # B alone opens nothing
    assert len(result["interacting_pairs"]) == 1
    pair = result["interacting_pairs"][0]
    assert pair["mutations"] == ["disable A", "disable B"]
    assert pair["both_clean"] is False
    # The unique contribution is e2, not e1 (e1 is already A's alone violation).
    assert [v["path"] for v in pair["violations"]] == [["e2"]]


def test_cli_pairs_membership_example(capsys):
    code = main(
        [
            "pairs",
            str(EXAMPLES / "membership.env.json"),
            "--mutations",
            str(EXAMPLES / "membership.mutations.json"),
            "--json",
        ]
    )
    assert code == 0
    import json

    payload = json.loads(capsys.readouterr().out)
    assert payload["singles"] == ["g3"]
    assert len(payload["interacting_pairs"]) == 1
    assert payload["interacting_pairs"][0]["mutations"] == ["g1", "g2"]