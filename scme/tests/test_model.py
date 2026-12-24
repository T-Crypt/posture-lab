"""Model loading, validation, and round-trip behavior."""

import json
from pathlib import Path

import pytest

from scme.model import ModelError, SecurityEnvironment

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ENV_PATH = EXAMPLES / "baseline.env.json"


def load_example() -> SecurityEnvironment:
    return SecurityEnvironment.load(ENV_PATH)


def test_loads_example_environment():
    env = load_example()
    assert env.meta["name"] == "contoso-lab"
    assert len(env.principals) == 3
    assert len(env.resources) == 2
    assert len(env.controls) == 4
    assert len(env.edges) == 4


def test_round_trip_preserves_document():
    env = load_example()
    assert SecurityEnvironment.from_dict(env.to_dict()).to_dict() == env.to_dict()


def test_edges_get_generated_ids_when_absent():
    data = load_example().to_dict()
    del data["edges"][0]["id"]
    env = SecurityEnvironment.from_dict(data)
    assert env.edges[0].id == "edge-0"


def test_unknown_edge_endpoint_rejected():
    data = load_example().to_dict()
    data["edges"][0]["to"] = "nowhere"
    with pytest.raises(ModelError, match="unknown target"):
        SecurityEnvironment.from_dict(data)


def test_unknown_required_control_rejected():
    data = load_example().to_dict()
    data["edges"][0]["requires"] = ["no-such-control"]
    with pytest.raises(ModelError, match="unknown required control"):
        SecurityEnvironment.from_dict(data)


def test_unknown_backup_of_rejected():
    data = load_example().to_dict()
    data["resources"][0]["backup_of"] = "nowhere"
    with pytest.raises(ModelError, match="unknown backup_of"):
        SecurityEnvironment.from_dict(data)


def test_backup_of_round_trips():
    data = load_example().to_dict()
    data["resources"][1]["backup_of"] = data["resources"][0]["id"]
    env = SecurityEnvironment.from_dict(data)
    assert env.resources[1].backup_of == env.resources[0].id
    assert env.to_dict()["resources"][1]["backup_of"] == env.resources[0].id


def test_duplicate_control_id_rejected():
    data = load_example().to_dict()
    data["controls"].append(dict(data["controls"][0]))
    with pytest.raises(ModelError, match="duplicate control id"):
        SecurityEnvironment.from_dict(data)


def test_bad_api_version_rejected():
    data = load_example().to_dict()
    data["apiVersion"] = "posture/v9"
    with pytest.raises(ModelError, match="apiVersion"):
        SecurityEnvironment.from_dict(data)


def test_invalid_json_reports_path(tmp_path):
    bad = tmp_path / "broken.json"
    bad.write_text("{not json")
    with pytest.raises(ModelError, match="invalid JSON"):
        SecurityEnvironment.load(bad)


def test_json_output_is_schema_shaped():
    data = load_example().to_dict()
    assert set(data) == {
        "apiVersion",
        "kind",
        "meta",
        "principals",
        "resources",
        "controls",
        "edges",
    }
    assert json.dumps(data)  # serializable