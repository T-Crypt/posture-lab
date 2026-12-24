"""Genealogy: first break, joint causes, minimal revert set, restore plan."""

import json
from pathlib import Path

from sdg.events import load_jsonl
from sdg.genealogy import analyze, find_first_break, joint_causes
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