"""CLI contract: commands, output shapes, and exit codes."""

import json
from pathlib import Path

import pytest

from scme.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV = str(EXAMPLES / "baseline.env.json")
MUTATIONS = str(EXAMPLES / "mutations.json")


def test_check_clean_exits_zero(capsys):
    code = main(["check", ENV])
    assert code == 0
    assert "OK" in capsys.readouterr().out


def test_check_json_is_machine_readable(capsys):
    code = main(["check", ENV, "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["violations"] == []


def test_mutate_reports_violations_and_minimal_subset(capsys):
    code = main(["mutate", "--env", ENV, "--mutations", MUTATIONS, "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["violations"]) == 1
    assert payload["minimal_violating_subset"] == ["m1", "m2"]
    assert payload["violations_per_mutation"] == {"m1": 0, "m2": 0, "m3": 0, "m4": 0}


def test_mutate_human_output_names_path_and_weakened_controls(capsys):
    code = main(["mutate", "--env", ENV, "--mutations", MUTATIONS])
    assert code == 1
    out = capsys.readouterr().out
    assert "alice -> mgmt-rmm via e-alice-rmm" in out
    assert "newly weakened: ca-mfa, rmm-access" in out


def test_essential_exits_zero_with_table(capsys):
    code = main(["essential", ENV, "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    bearing = {row["control"]: row["load_bearing"] for row in payload["controls"]}
    assert bearing["edr-policy"] is True
    assert bearing["ca-mfa"] is False


def test_missing_file_exits_two(capsys):
    code = main(["check", str(EXAMPLES / "nope.json")])
    assert code == 2
    assert "error:" in capsys.readouterr().err


def test_unknown_command_exits_two():
    with pytest.raises(SystemExit) as excinfo:
        main(["frobnicate"])
    assert excinfo.value.code == 2