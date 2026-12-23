"""CLI contract: commands, output shapes, and exit codes."""

import json
from pathlib import Path

import pytest

from sdg.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV = str(EXAMPLES / "baseline.env.json")
EVENTS = str(EXAMPLES / "audit.jsonl")


def test_replay_reports_timeline_and_exits_one_on_break(capsys):
    code = main(["replay", "--env", ENV, "--events", EVENTS])
    assert code == 1
    out = capsys.readouterr().out
    assert "v0  baseline" in out
    assert "BROKEN (1)" in out
    assert "alice -> mgmt-rmm via e-alice-rmm" in out


def test_replay_json_shape(capsys):
    code = main(["replay", "--env", ENV, "--events", EVENTS, "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["versions"]) == 5
    assert payload["versions"][2]["event"] == "ch-002"
    assert payload["versions"][2]["broken"] is True


def test_blame_names_first_break_and_joint_cause(capsys):
    code = main(["blame", "--env", ENV, "--events", EVENTS, "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["first_break"]["id"] == "ch-002"
    assert [[c["id"] for c in group] for group in payload["joint_causes"]] == [["ch-001", "ch-002"]]
    assert payload["restore"]["verification"]["clean"] is True


def test_blame_human_output_tells_the_story(capsys):
    code = main(["blame", "--env", ENV, "--events", EVENTS])
    assert code == 1
    out = capsys.readouterr().out
    assert "first break: ch-002" in out
    assert "set 1: ch-001 + ch-002" in out
    assert "minimal restore: revert" in out


def test_restore_plan_verifies_clean(capsys):
    code = main(["restore-plan", "--env", ENV, "--events", EVENTS, "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["restore"]["verification"]["clean"] is True


def test_clean_history_exits_zero(capsys, tmp_path):
    events = tmp_path / "clean.jsonl"
    row = {
        "id": "ch-x", "ts": "2026-11-05T00:00:00Z", "actor": "admin-a", "source": "test",
        "target": "control:edr-policy", "operation": "update",
        "state_after": {"active": True, "exclusions": ["unrelated\\path"]},
    }
    events.write_text(json.dumps(row) + "\n")
    assert main(["blame", "--env", ENV, "--events", str(events)]) == 0
    assert "no invariant violation" in capsys.readouterr().out


def test_missing_file_exits_two(capsys):
    code = main(["replay", "--env", ENV, "--events", str(EXAMPLES / "nope.jsonl")])
    assert code == 2
    assert "error:" in capsys.readouterr().err


def test_unknown_command_exits_two():
    with pytest.raises(SystemExit) as excinfo:
        main(["frobnicate"])
    assert excinfo.value.code == 2