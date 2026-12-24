"""Cross-track bridge (roadmap cross-track #1): scme replays sdg's drift.

The two packages stay independent, but they share the posture/v0 IR and the
conformance evaluator contract. This test proves the seam: converting an sdg
ChangeEvent stream into scme mutations and applying them reproduces exactly the
environment sdg's own replay produces, for every fixture story. It also pins the
bridge's purity and its one documented limitation (control create has no scme
counterpart).
"""

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_ROOT / "scripts"))

import drift_bridge
from sdg.events import ChangeEvent, load_jsonl
from sdg.model import SecurityEnvironment

EXAMPLES = _ROOT / "sdg" / "examples"

# (baseline environment, sdg drift history) for every fixture story.
STORIES = [
    ("membership.env.json", "audit-membership.jsonl"),
    ("field-revert.env.json", "audit-field-revert.jsonl"),
    ("baseline.env.json", "audit.jsonl"),
]


def _load(env_name: str, events_name: str):
    baseline = SecurityEnvironment.load(EXAMPLES / env_name)
    events = load_jsonl(EXAMPLES / events_name)
    return baseline, events


@pytest.mark.parametrize("env_name,events_name", STORIES)
def test_scme_mutation_replay_equals_sdg_replay(env_name, events_name):
    baseline, events = _load(env_name, events_name)
    sdg_env = drift_bridge.sdg_replay(baseline, events)
    scme_env = drift_bridge.scme_replay(baseline, events)
    assert scme_env.to_dict() == sdg_env.to_dict()


@pytest.mark.parametrize("env_name,events_name", STORIES)
def test_verify_reports_agreement(env_name, events_name):
    baseline, events = _load(env_name, events_name)
    result = drift_bridge.verify(baseline, events)
    assert result["agree"] is True
    assert result["diff"] is None
    assert result["mutations"] > 0


def test_drift_to_mutations_does_not_modify_inputs():
    baseline, events = _load("membership.env.json", "audit-membership.jsonl")
    before = baseline.to_dict()
    drift_bridge.drift_to_mutations(events, baseline)
    assert baseline.to_dict() == before


def test_control_create_has_no_counterpart():
    baseline, _ = _load("membership.env.json", "audit-membership.jsonl")
    create = ChangeEvent(
        id="ch-x",
        ts="2026-12-01T00:00:00Z",
        actor="admin-a",
        source="entra-audit",
        target="control:new-control",
        operation="create",
        state_after={"class": "network", "kind": "firewall", "state": {"active": True}},
    )
    with pytest.raises(drift_bridge.BridgeError, match="no scme"):
        drift_bridge.drift_to_mutations([create], baseline)