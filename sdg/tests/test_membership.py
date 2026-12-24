"""People and reachability as event targets (adr/0004).

Scenario: a control change grants the contractors group RMM access, an HR
sync adds the intern to that group (first break), and later an unguarded
migration edge appears (worsening). Revert of either change in the breaking
pair restores the secure state; both are reported as alternatives.
"""

import json
from pathlib import Path

import pytest

from sdg.cli import main
from sdg.events import ChangeEvent, EventError, load_jsonl
from sdg.genealogy import analyze
from sdg.model import DriftError, SecurityEnvironment
from sdg.replay import ReplayError, apply_event, replay

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV = EXAMPLES / "membership.env.json"
EVENTS = EXAMPLES / "audit-membership.jsonl"


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(ENV)


def fixture_events() -> list[ChangeEvent]:
    return load_jsonl(EVENTS)


def event(event_id: str, kind: str, target: str, operation: str, state_after=None, **kwargs) -> ChangeEvent:
    return ChangeEvent(
        id=event_id,
        ts=kwargs.get("ts", "2026-12-01T00:00:00Z"),
        actor=kwargs.get("actor", "test"),
        source="test",
        target=f"{kind}:{target}",
        operation=operation,
        state_after=state_after,
        note=kwargs.get("note"),
    )


# --- replay of principal and edge events ---


def test_membership_replay_timeline():
    versions = replay(baseline(), fixture_events())
    assert len(versions) == 4
    assert not versions[0].broken
    assert not versions[1].broken  # ch-m1 alone is benign
    assert versions[2].broken  # ch-m2 completes the pair
    assert versions[2].event.id == "ch-m2"
    assert len(versions[3].violations) == 2  # ch-m3 adds the unguarded edge


def test_add_group_event_is_idempotent():
    ev = event("a1", "principal", "temp-intern", "add_group", {"group": "contractors"})
    once = apply_event(baseline(), ev)
    twice = apply_event(once, ev)
    assert once.principal("temp-intern").groups == twice.principal("temp-intern").groups
    assert "contractors" in once.principal("temp-intern").groups


def test_remove_group_event():
    ev = event("r1", "principal", "temp-intern", "remove_group", {"group": "staff"})
    out = apply_event(baseline(), ev)
    assert out.principal("temp-intern").groups == []


def test_principal_update_replaces_groups():
    ev = event("u1", "principal", "temp-intern", "update", {"groups": ["staff", "helpdesk"]})
    out = apply_event(baseline(), ev)
    assert out.principal("temp-intern").groups == ["staff", "helpdesk"]


def test_unknown_principal_rejected():
    ev = event("u2", "principal", "ghost", "add_group", {"group": "x"})
    with pytest.raises(ReplayError, match="does not exist"):
        apply_event(baseline(), ev)


def test_edge_create_event():
    ev = event(
        "e1",
        "edge",
        "e-legacy-migration",
        "create",
        {"from": "svc-legacy", "to": "mgmt-rmm", "via": "legacy-migration-link", "requires": []},
    )
    out = apply_event(baseline(), ev)
    assert out.edge("e-legacy-migration") is not None
    assert len(out.principals) == len(baseline().principals)


def test_edge_create_validates_endpoints():
    ev = event("e2", "edge", "e-bad", "create", {"from": "alice", "to": "nowhere", "via": "x"})
    with pytest.raises(DriftError, match="endpoints must exist"):
        apply_event(baseline(), ev)


def test_edge_delete_event():
    created = event(
        "e3",
        "edge",
        "e-legacy-migration",
        "create",
        {"from": "svc-legacy", "to": "mgmt-rmm", "via": "legacy-migration-link", "requires": []},
    )
    deleted = event("e4", "edge", "e-legacy-migration", "delete")
    out = apply_event(apply_event(baseline(), created), deleted)
    assert out.edge("e-legacy-migration") is None


def test_edge_create_duplicate_rejected():
    ev = event(
        "e5",
        "edge",
        "e-intern-rmm",
        "create",
        {"from": "alice", "to": "mgmt-rmm", "via": "x", "requires": []},
    )
    with pytest.raises(ReplayError, match="already exists"):
        apply_event(baseline(), ev)


def test_edge_delete_unknown_rejected():
    with pytest.raises(ReplayError, match="does not exist"):
        apply_event(baseline(), event("e6", "edge", "e-ghost", "delete"))


# --- event validation ---


def test_unknown_target_kind_rejected(tmp_path):
    path = tmp_path / "events.jsonl"
    row = {"id": "x", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "user:alice",
           "operation": "update", "state_after": {}}
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(EventError, match="target must be"):
        load_jsonl(path)


def test_operation_valid_per_target_kind(tmp_path):
    path = tmp_path / "events.jsonl"
    row = {"id": "x", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "principal:temp-intern",
           "operation": "delete", "state_after": None}
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(EventError, match="not valid for target kind"):
        load_jsonl(path)


def test_add_group_requires_group_name(tmp_path):
    path = tmp_path / "events.jsonl"
    row = {"id": "x", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "principal:temp-intern",
           "operation": "add_group", "state_after": {"group": ""}}
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(EventError, match="state_after.group"):
        load_jsonl(path)


def test_edge_create_requires_from_to_via(tmp_path):
    path = tmp_path / "events.jsonl"
    row = {"id": "x", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "edge:e1",
           "operation": "create", "state_after": {"from": "alice", "via": "x"}}
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(EventError, match="state_after.to"):
        load_jsonl(path)


# --- genealogy over the membership story ---


def test_membership_first_break_and_joint_cause():
    blame = analyze(replay(baseline(), fixture_events()))
    assert blame.first_break["id"] == "ch-m2"
    assert [[c["id"] for c in group] for group in blame.joint_causes] == [["ch-m1", "ch-m2"]]
    assert blame.individually_benign == {"ch-m1": 0, "ch-m2": 0}


def test_membership_restore_alternatives():
    blame = analyze(replay(baseline(), fixture_events()))
    assert len(blame.minimal_reverts) == 1
    assert blame.minimal_reverts[0]["id"] in {"ch-m1", "ch-m2"}
    alt_sets = [{c["id"] for c in group} for group in blame.alternative_reverts]
    assert alt_sets == [{"ch-m1"}, {"ch-m2"}]
    assert blame.restore["verification"]["clean"] is True


def test_revert_of_principal_event_restores_groups():
    from sdg.genealogy import revert_all

    versions = replay(baseline(), fixture_events())
    break_env = versions[2].env
    candidates = [versions[1].event, versions[2].event]
    reverted = revert_all(break_env, candidates, baseline())
    assert reverted.principal("temp-intern").groups == ["staff"]
    assert reverted.to_dict() == baseline().to_dict()


# --- CLI ---


def test_cli_blame_membership(capsys):
    code = main(["blame", "--env", str(ENV), "--events", str(EVENTS), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["first_break"]["id"] == "ch-m2"
    assert len(payload["alternative_reverts"]) == 2
    assert payload["restore"]["verification"]["clean"] is True


def test_cli_restore_plan_membership(capsys):
    code = main(["restore-plan", "--env", str(ENV), "--events", str(EVENTS)])
    assert code == 0
    out = capsys.readouterr().out
    assert "verification: clean" in out
    assert "alternative minimal restores:" in out