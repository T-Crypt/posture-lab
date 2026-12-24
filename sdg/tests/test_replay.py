"""Event loading and replay: determinism, application semantics, errors."""

from pathlib import Path

import pytest

from sdg.events import ChangeEvent, EventError, load_jsonl
from sdg.model import DriftError, SecurityEnvironment
from sdg.replay import ReplayError, apply_event, replay

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV_PATH = EXAMPLES / "baseline.env.json"
EVENTS_PATH = EXAMPLES / "audit.jsonl"


def baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(ENV_PATH)


def fixture_events() -> list[ChangeEvent]:
    return load_jsonl(EVENTS_PATH)


def test_fixture_replay_shape():
    versions = replay(baseline(), fixture_events())
    assert len(versions) == 5
    assert versions[0].event is None
    assert not versions[0].broken
    assert not versions[1].broken  # ch-001 alone is benign
    assert versions[2].broken  # ch-002 completes the combination
    assert versions[2].event.id == "ch-002"


def test_replay_is_deterministic():
    events = fixture_events()
    first = replay(baseline(), events)
    second = replay(baseline(), events)
    assert [v.env.to_dict() for v in first] == [v.env.to_dict() for v in second]
    assert [v.violations for v in first] == [v.violations for v in second]


def test_replay_does_not_mutate_baseline():
    env = baseline()
    before = env.to_dict()
    replay(env, fixture_events())
    assert env.to_dict() == before


def test_events_sorted_by_ts_then_id(tmp_path):
    path = tmp_path / "events.jsonl"
    rows = [
        {"id": "b", "ts": "2026-01-02T00:00:00Z", "actor": "x", "target": "control:ca-mfa",
         "operation": "update", "state_after": {"enforced": True, "exceptions": []}},
        {"id": "a", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "control:ca-mfa",
         "operation": "update", "state_after": {"enforced": True, "exceptions": []}},
    ]
    path.write_text("\n".join(__import__("json").dumps(r) for r in rows))
    events = load_jsonl(path)
    assert [e.id for e in events] == ["a", "b"]


def test_duplicate_event_ids_rejected(tmp_path):
    path = tmp_path / "events.jsonl"
    row = {"id": "dup", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "control:ca-mfa",
           "operation": "update", "state_after": {"enforced": True, "exceptions": []}}
    path.write_text(__import__("json").dumps(row) + "\n" + __import__("json").dumps(row))
    with pytest.raises(EventError, match="duplicate event id"):
        load_jsonl(path)


def test_bad_target_rejected(tmp_path):
    path = tmp_path / "events.jsonl"
    row = {"id": "x", "ts": "2026-01-01T00:00:00Z", "actor": "x", "target": "user:alice",
           "operation": "update", "state_after": {}}
    path.write_text(__import__("json").dumps(row))
    with pytest.raises(EventError, match="target must be '<kind>:<id>'"):
        load_jsonl(path)


def test_create_then_delete_lifecycle():
    created = ChangeEvent(
        id="c1", ts="2026-01-01T00:00:00Z", actor="t", source="test",
        target="control:extra-guard", operation="create",
        state_after={"class": "workflow", "kind": "policy_active", "state": {"active": True}},
    )
    deleted = ChangeEvent(
        id="c2", ts="2026-01-02T00:00:00Z", actor="t", source="test",
        target="control:extra-guard", operation="delete",
    )
    versions = replay(baseline(), [created, deleted])
    assert versions[1].env.control("extra-guard") is not None
    assert versions[2].env.control("extra-guard") is None


def test_delete_with_dangling_edges_rejected():
    event = ChangeEvent(
        id="d1", ts="2026-01-01T00:00:00Z", actor="t", source="test",
        target="control:ca-mfa", operation="delete",
    )
    with pytest.raises(ReplayError, match="dangling edges"):
        apply_event(baseline(), event)


def test_update_missing_control_rejected():
    event = ChangeEvent(
        id="u1", ts="2026-01-01T00:00:00Z", actor="t", source="test",
        target="control:ghost", operation="update", state_after={"active": True},
    )
    with pytest.raises(ReplayError, match="does not exist"):
        apply_event(baseline(), event)


def test_unknown_control_kind_fails_at_evaluation():
    from sdg.evaluate import is_effective

    env = baseline()
    control = type(env.controls[0])(id="weird", control_class="workflow", kind="not_a_kind", state={})
    edge = env.edges[0]
    principal = env.principals[0]
    with pytest.raises(DriftError, match="unknown control kind"):
        is_effective(control, principal, edge)