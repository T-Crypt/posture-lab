"""Genealogy: first break, joint causes, minimal revert set, restore plan."""

import json
from pathlib import Path

from sdg.evaluate import evaluate
from sdg.events import ChangeEvent, load_jsonl
from sdg.genealogy import (
    _ABSENT,
    MAX_ALTERNATIVE_CANDIDATES,
    MAX_JOINT_CANDIDATES,
    _joint_causes_delta,
    _joint_causes_exhaustive,
    _revert,
    alternative_revert_sets,
    analyze,
    apply_field_reverts,
    ddmin_minimal_violation,
    field_reverts,
    find_first_break,
    joint_causes,
    minimal_field_revert,
    restore_plan,
)
from sdg.model import SecurityEnvironment
from sdg.replay import replay

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CONFORMANCE = (
    Path(__file__).resolve().parents[2] / "schema" / "conformance" / "v0" / "evaluator-cases.json"
)


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(EXAMPLES / "baseline.env.json")


def fixture_versions():
    return replay(baseline(), load_jsonl(EXAMPLES / "audit.jsonl"))


def test_first_break_is_ch_002():
    versions = fixture_versions()
    first = find_first_break(versions)
    assert first is not None
    assert first.event.id == "ch-002"
    assert first.index == 2


def test_joint_cause_is_the_two_change_combination():
    blame = analyze(fixture_versions())
    assert len(blame.joint_causes) == 1
    group = blame.joint_causes[0]
    assert [c["id"] for c in group] == ["ch-001", "ch-002"]
    # The summary records the state each change moved away from.
    assert group[0]["state_before"] == {"enforced": True, "exceptions": []}
    assert group[0]["state_after"] == {"enforced": True, "exceptions": ["alice"]}


def test_each_candidate_change_is_individually_benign():
    blame = analyze(fixture_versions())
    # Candidates are the changes up to and including the first break; the
    # post-break events (ch-003, ch-004) cannot cause it.
    assert set(blame.individually_benign) == {"ch-001", "ch-002"}
    assert all(count == 0 for count in blame.individually_benign.values())


def test_single_change_replays_stay_clean_but_pairs_break():
    events = load_jsonl(EXAMPLES / "audit.jsonl")
    by_id = {e.id: e for e in events}
    assert not replay(baseline(), [by_id["ch-001"]])[-1].violations
    assert not replay(baseline(), [by_id["ch-002"]])[-1].violations
    both = replay(baseline(), [by_id["ch-001"], by_id["ch-002"]])[-1]
    assert both.broken
    assert both.violations[0]["resource"] == "mgmt-rmm"
    assert both.violations[0]["principal"] == "alice"


def test_minimal_restore_is_a_single_verified_revert():
    blame = analyze(fixture_versions())
    assert len(blame.minimal_reverts) == 1
    assert blame.minimal_reverts[0]["id"] in {"ch-001", "ch-002"}
    assert blame.restore["verification"]["clean"] is True
    assert blame.restore["verification"]["violations"] == []


def test_clean_history_has_no_first_break(tmp_path):
    path = tmp_path / "clean.jsonl"
    row = {
        "id": "ch-x", "ts": "2026-11-05T00:00:00Z", "actor": "admin-a", "source": "test",
        "target": "control:edr-policy", "operation": "update",
        "state_after": {"active": True, "exclusions": ["unrelated\\path"]},
    }
    path.write_text(json.dumps(row) + "\n")
    versions = replay(baseline(), load_jsonl(path))
    blame = analyze(versions)
    assert blame.first_break is None
    assert blame.joint_causes == []


def test_joint_causes_finds_nothing_on_clean_history():
    versions = fixture_versions()[:2]  # baseline + ch-001 only
    assert joint_causes(versions[0].env, []) == []


def test_conformance_cases_hold_for_sdg_evaluator():
    from sdg.evaluate import evaluate

    cases = json.loads(CONFORMANCE.read_text(encoding="utf-8"))["cases"]
    for case in cases:
        env = SecurityEnvironment.from_dict(case["env"])
        violations = evaluate(env)
        assert len(violations) == case["expected_violations"], case["name"]
        for expected in case.get("expected", []):
            match = [
                v
                for v in violations
                if v["resource"] == expected["resource"] and v["principal"] == expected["principal"]
            ]
            assert match, f"{case['name']}: no violation for {expected}"
            assert match[0]["path"] == expected["path"], case["name"]


# --- delta debugging joint-cause search (roadmap sdg #3) ---


def test_ddmin_finds_a_minimal_violating_subset():
    # A hidden interaction: the predicate violates only when both index 5 and
    # index 40 are present. ddmin must reduce the full set to exactly that pair.
    candidates = list(range(200))
    calls = {"n": 0}

    def violates(subset):
        calls["n"] += 1
        return 5 in subset and 40 in subset

    result = ddmin_minimal_violation(candidates, violates)
    assert set(result) == {5, 40}
    # Near-linear: far below the C(200, 2) = 19900 a pairwise scan would cost.
    assert calls["n"] < 2000


def test_ddmin_returns_none_when_the_input_does_not_violate():
    candidates = list(range(10))
    # The predicate needs an element that is not in the candidate set.
    assert ddmin_minimal_violation(candidates, lambda subset: 999 in subset) is None


def test_delta_path_matches_exhaustive_on_the_membership_fixture():
    env = SecurityEnvironment.load(EXAMPLES / "membership.env.json")
    versions = replay(env, load_jsonl(EXAMPLES / "audit-membership.jsonl"))
    first_break = find_first_break(versions)
    candidates = [
        versions[i].event for i in range(1, first_break.index + 1) if versions[i].event is not None
    ]
    exhaustive = [[c.id for c in group] for group in _joint_causes_exhaustive(env, candidates)]
    delta = [[c.id for c in group] for group in _joint_causes_delta(env, candidates)]
    assert delta == exhaustive == [["ch-m1", "ch-m2"]]


def _noise_scenario():
    """40 individually-benign noise events ahead of the real breaking pair."""
    env = SecurityEnvironment.load(EXAMPLES / "membership.env.json")
    real = load_jsonl(EXAMPLES / "audit-membership.jsonl")
    noise = [
        ChangeEvent(
            id=f"noise-{i:02d}",
            ts=f"2026-11-01T00:{i:02d}:00Z",
            actor="sync",
            source="test",
            target="principal:temp-intern",
            operation="add_group",
            state_after={"group": f"inert-group-{i}"},
        )
        for i in range(40)
    ]
    return env, replay(env, noise + real)


def test_joint_causes_routes_large_candidate_sets_to_delta_debugging():
    env, versions = _noise_scenario()
    first_break = find_first_break(versions)
    candidates = [
        versions[i].event for i in range(1, first_break.index + 1) if versions[i].event is not None
    ]
    assert len(candidates) > MAX_JOINT_CANDIDATES  # confirms the delta path is taken
    result = [[c.id for c in group] for group in joint_causes(env, candidates)]
    # The hidden interaction survives 40 benign distractors.
    assert result == [["ch-m1", "ch-m2"]]


# --- full revert lattice (roadmap sdg #5) ---


def _two_violation_env(c1_active: bool, c2_active: bool) -> SecurityEnvironment:
    """Two independent violations, each guarded by its own control."""
    return SecurityEnvironment.from_dict(
        {
            "apiVersion": "posture/v0",
            "kind": "SecurityEnvironment",
            "meta": {"name": "two-viol", "provider": "generic"},
            "principals": [
                {"id": "p1", "type": "user", "groups": []},
                {"id": "p2", "type": "user", "groups": []},
            ],
            "resources": [
                {"id": "R1", "type": "management_plane", "protection": "required", "admin_groups": ["admins"]},
                {"id": "R2", "type": "management_plane", "protection": "required", "admin_groups": ["admins"]},
            ],
            "controls": [
                {"id": "c1", "class": "network", "kind": "policy_active", "state": {"active": c1_active}},
                {"id": "c2", "class": "network", "kind": "policy_active", "state": {"active": c2_active}},
            ],
            "edges": [
                {"id": "e1", "from": "p1", "to": "R1", "via": "x", "requires": ["c1"]},
                {"id": "e2", "from": "p2", "to": "R2", "via": "x", "requires": ["c2"]},
            ],
        }
    )


def _control_event(event_id: str, control: str, active: bool) -> ChangeEvent:
    return ChangeEvent(
        id=event_id,
        ts="2026-01-01T00:00:00Z",
        actor="a",
        source="test",
        target=f"control:{control}",
        operation="update",
        state_after={"active": active},
    )


def _inert_group_events(count: int) -> list[ChangeEvent]:
    """add_group events for a group no edge or control references: individually
    and jointly inert, so they pad a candidate set without changing reachability."""
    return [
        ChangeEvent(
            id=f"inert-{i:02d}",
            ts=f"2026-01-01T01:{i:02d}:00Z",
            actor="sync",
            source="test",
            target="principal:p1",
            operation="add_group",
            state_after={"group": f"inert-group-{i}"},
        )
        for i in range(count)
    ]


def test_revert_lattice_finds_a_size_two_minimal_set():
    # Two independent violations, each guarded by its own control. Neither
    # single revert cleans; only reverting both does, so the minimal cleaning
    # set has size 2.
    baseline = _two_violation_env(True, True)
    break_env = _two_violation_env(False, False)
    e1 = _control_event("e1", "c1", False)
    e2 = _control_event("e2", "c2", False)
    lattice = alternative_revert_sets(break_env, [e1, e2], baseline)
    assert [[c.id for c in group] for group in lattice] == [["e1", "e2"]]


def test_revert_lattice_delta_path_finds_size_two_at_scale():
    # Same size-2 story padded past MAX_ALTERNATIVE_CANDIDATES with inert
    # events. The old enumeration capped to size-1 reverts here and would have
    # reported nothing; the delta path finds the size-2 set.
    baseline = _two_violation_env(True, True)
    break_env = _two_violation_env(False, False)
    e1 = _control_event("e1", "c1", False)
    e2 = _control_event("e2", "c2", False)
    candidates = [e1, e2] + _inert_group_events(MAX_ALTERNATIVE_CANDIDATES + 2)
    assert len(candidates) > MAX_ALTERNATIVE_CANDIDATES  # confirms the delta path
    lattice = alternative_revert_sets(break_env, candidates, baseline)
    assert [[c.id for c in group] for group in lattice] == [["e1", "e2"]]


# --- field-level revert (roadmap sdg #4, adr/0008) ---


def _group_restriction_env(allowed_groups: list[str], ticket: str) -> SecurityEnvironment:
    """A group restriction guards an admin path; `ticket` is an inert state key."""
    return SecurityEnvironment.from_dict(
        {
            "apiVersion": "posture/v0",
            "kind": "SecurityEnvironment",
            "meta": {"name": "field-revert", "provider": "generic"},
            "principals": [
                {"id": "alice", "type": "user", "groups": ["contractors"]},
                {"id": "admin1", "type": "user", "groups": ["it-admins"]},
            ],
            "resources": [
                {"id": "mgmt", "type": "management_plane", "protection": "required", "admin_groups": ["it-admins"]},
            ],
            "controls": [
                {
                    "id": "gr",
                    "class": "network",
                    "kind": "group_restriction",
                    "state": {"default_deny": True, "allowed_groups": allowed_groups, "ticket": ticket},
                }
            ],
            "edges": [
                {"id": "e-admin", "from": "admin1", "to": "mgmt", "via": "x", "requires": ["gr"]},
                {"id": "e-alice", "from": "alice", "to": "mgmt", "via": "x", "requires": ["gr"]},
            ],
        }
    )


def _multi_field_event() -> ChangeEvent:
    """One update that expanded allowed_groups (breaking) and reticketed (inert)."""
    return ChangeEvent(
        id="e1",
        ts="2026-01-01T00:00:00Z",
        actor="a",
        source="test",
        target="control:gr",
        operation="update",
        state_before={"default_deny": True, "allowed_groups": ["it-admins"], "ticket": "SEC-1"},
        state_after={
            "default_deny": True,
            "allowed_groups": ["it-admins", "contractors"],
            "ticket": "SEC-2",
        },
    )


def test_field_reverts_split_a_multi_field_update():
    base = _group_restriction_env(["it-admins"], "SEC-1")
    fields = field_reverts(_multi_field_event(), base)
    assert {f.field for f in fields} == {"allowed_groups", "ticket"}
    # default_deny was unchanged, so it is not a revertible field.
    assert "default_deny" not in {f.field for f in fields}


def test_minimal_field_revert_narrows_to_the_broken_field():
    base = _group_restriction_env(["it-admins"], "SEC-1")
    break_env = _group_restriction_env(["it-admins", "contractors"], "SEC-2")
    event = _multi_field_event()
    assert evaluate(break_env)  # the break is real
    out, chosen = minimal_field_revert(break_env, event, base)
    assert [f.field for f in chosen] == ["allowed_groups"]  # only the breaking field
    assert not evaluate(out)  # and it is enough
    # The benign field change survives; a target-granular revert would lose it.
    assert out.control("gr").state["ticket"] == "SEC-2"
    assert out.control("gr").state["allowed_groups"] == ["it-admins"]


def test_target_level_revert_over_reverts():
    base = _group_restriction_env(["it-admins"], "SEC-1")
    break_env = _group_restriction_env(["it-admins", "contractors"], "SEC-2")
    out = _revert(break_env, _multi_field_event(), base)
    # Whole-target revert restores the entire baseline state, ticket included.
    assert out.control("gr").state == {
        "default_deny": True,
        "allowed_groups": ["it-admins"],
        "ticket": "SEC-1",
    }


def test_minimal_field_revert_none_when_fields_do_not_touch_the_break():
    # A later inert event: its only changed field is the ticket, while the break
    # lives in allowed_groups. No subset of its reverts can clean the break.
    base = _group_restriction_env(["it-admins"], "SEC-1")
    break_env = _group_restriction_env(["it-admins", "contractors"], "SEC-2")
    inert_event = ChangeEvent(
        id="e2",
        ts="2026-01-01T01:00:00Z",
        actor="a",
        source="test",
        target="control:gr",
        operation="update",
        state_before={
            "default_deny": True,
            "allowed_groups": ["it-admins", "contractors"],
            "ticket": "SEC-2",
        },
        state_after={
            "default_deny": True,
            "allowed_groups": ["it-admins", "contractors"],
            "ticket": "SEC-3",
        },
    )
    out, chosen = minimal_field_revert(break_env, inert_event, base)
    assert chosen is None
    assert out is break_env


def test_principal_add_group_field_revert_drops_the_added_group():
    base = SecurityEnvironment.from_dict(
        {
            "apiVersion": "posture/v0",
            "kind": "SecurityEnvironment",
            "meta": {"name": "p", "provider": "generic"},
            "principals": [{"id": "alice", "type": "user", "groups": ["staff"]}],
        }
    )
    current = base.clone()
    current.principal("alice").groups.append("admins")  # the event's effect
    event = ChangeEvent(
        id="e1",
        ts="2026-01-01T00:00:00Z",
        actor="a",
        source="test",
        target="principal:alice",
        operation="add_group",
        state_after={"group": "admins"},
    )
    fields = field_reverts(event, base)
    assert [(f.field, f.restore is _ABSENT) for f in fields] == [("admins", True)]
    out = apply_field_reverts(current, fields)
    assert out.principal("alice").groups == ["staff"]


def test_restore_plan_offers_a_narrower_field_revert():
    base = _group_restriction_env(["it-admins"], "SEC-1")
    break_env = _group_restriction_env(["it-admins", "contractors"], "SEC-2")
    event = _multi_field_event()
    plan = restore_plan(base, break_env, [event])
    # The whole-target revert is clean but also reverts the inert ticket change;
    # the plan offers the narrower field-level option alongside it.
    assert plan["verification"]["clean"]
    narrower = plan["narrower_field_revert"]
    assert narrower["change"] == "e1"
    assert narrower["revert_fields"] == ["allowed_groups"]
    assert narrower["preserved_fields"] == ["ticket"]
    assert narrower["verification"]["clean"]


def test_restore_plan_has_no_narrower_option_for_single_field_events():
    # A one-field update has nothing to preserve, so no narrower option appears.
    base = _group_restriction_env(["it-admins"], "SEC-1")
    break_env = _group_restriction_env(["it-admins", "contractors"], "SEC-1")
    event = ChangeEvent(
        id="e1",
        ts="2026-01-01T00:00:00Z",
        actor="a",
        source="test",
        target="control:gr",
        operation="update",
        state_before={"default_deny": True, "allowed_groups": ["it-admins"], "ticket": "SEC-1"},
        state_after={"default_deny": True, "allowed_groups": ["it-admins", "contractors"], "ticket": "SEC-1"},
    )
    plan = restore_plan(base, break_env, [event])
    assert "narrower_field_revert" not in plan