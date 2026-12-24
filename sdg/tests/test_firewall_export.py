"""Firewall rule export builder and CLI (roadmap scme #5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from scme.cli import main as scme_main

from sdg.cli import main as sdg_main
from sdg.export.firewall import BuilderError, build_environment

RULES = Path(__file__).resolve().parents[1] / "examples" / "firewall-rules.json"


def _rules():
    return json.loads(RULES.read_text(encoding="utf-8"))


def test_fixture_builds_one_active_firewall_control():
    env = build_environment(_rules())
    control = env["controls"][0]
    assert control["kind"] == "firewall"
    assert control["state"]["active"] is True
    assert control["state"]["allow_protocols"] == ["tcp"]
    assert control["state"]["allow_workloads"] == ["agent.exe"]
    assert env["principals"] == []
    assert env["resources"] == []
    assert env["edges"] == []
    assert env["meta"]["provider"] == "firewall"


def test_profiles_document_decides_active():
    off = [{"Name": "Domain", "Enabled": False}, {"Name": "Private", "Enabled": False}]
    on = [{"Name": "Domain", "Enabled": False}, {"Name": "Private", "Enabled": True}]
    assert build_environment(_rules(), off)["controls"][0]["state"]["active"] is False
    assert build_environment(_rules(), on)["controls"][0]["state"]["active"] is True


def test_disabled_and_block_rules_open_nothing():
    # The fixture's disabled rule and block rule are both UDP; an active tcp
    # allow rule is the only thing in the allow list.
    state = build_environment(_rules())["controls"][0]["state"]
    assert state["allow_protocols"] == ["tcp"]


def test_any_protocol_and_program_name_nothing():
    state = build_environment(_rules())["controls"][0]["state"]
    assert "any" not in state["allow_protocols"]
    assert state["allow_workloads"] == ["agent.exe"]


def test_malformed_rules_raise():
    with pytest.raises(BuilderError):
        build_environment([{"Enabled": True, "Action": "Allow"}])
    with pytest.raises(BuilderError):
        build_environment([{"Name": "x", "Enabled": True, "Action": "Permit"}])
    with pytest.raises(BuilderError):
        build_environment([{"Name": "x", "Enabled": "yes", "Action": "Allow"}])
    with pytest.raises(BuilderError):
        build_environment({"nope": []})


def test_cli_builds_a_baseline_scme_accepts(tmp_path):
    out = tmp_path / "fw.env.json"
    assert sdg_main(["firewall-build-baseline", "--input", str(RULES), "--out", str(out)]) == 0
    assert out.exists()
    assert scme_main(["check", str(out)]) == 0