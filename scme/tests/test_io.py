"""Input loading: JSON by default, optional YAML (adr/0003, adr/0009).

JSON parsing is stdlib and always available; YAML uses pyyaml only when a
``.yaml``/``.yml`` file is loaded, so these tests skip cleanly where pyyaml is
absent. The point of the YAML tests is that a YAML document loads to exactly the
same IR as its JSON original.
"""

import json
from pathlib import Path

import pytest

from scme.io import InputError, load_document
from scme.model import ModelError, SecurityEnvironment
from scme.mutations import load_mutations

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_load_document_parses_json(tmp_path):
    p = tmp_path / "doc.json"
    p.write_text(json.dumps({"a": 1, "b": [2, 3]}))
    assert load_document(p) == {"a": 1, "b": [2, 3]}


def test_load_document_parses_yaml(tmp_path):
    yaml = pytest.importorskip("yaml")
    p = tmp_path / "doc.yaml"
    p.write_text(yaml.safe_dump({"a": 1, "b": [2, 3]}))
    assert load_document(p) == {"a": 1, "b": [2, 3]}


def test_load_document_accepts_yml_suffix(tmp_path):
    yaml = pytest.importorskip("yaml")
    p = tmp_path / "doc.yml"
    p.write_text(yaml.safe_dump({"a": 1}))
    assert load_document(p) == {"a": 1}


def test_invalid_json_raises_input_error(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    with pytest.raises(InputError, match="invalid JSON"):
        load_document(p)


def test_invalid_yaml_raises_input_error(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "bad.yaml"
    # A mapping value where a nested collection is expected, plus a bad indent.
    p.write_text("a: 1\n b: [unclosed\n")
    with pytest.raises(InputError, match="invalid YAML"):
        load_document(p)


def test_environment_loads_from_yaml_to_same_ir(tmp_path):
    yaml = pytest.importorskip("yaml")
    data = json.loads((EXAMPLES / "baseline.env.json").read_text())
    yaml_path = tmp_path / "baseline.env.yaml"
    yaml_path.write_text(yaml.safe_dump(data, sort_keys=False))
    assert SecurityEnvironment.load(yaml_path).to_dict() == SecurityEnvironment.load(
        EXAMPLES / "baseline.env.json"
    ).to_dict()


def test_mutation_pack_loads_from_yaml_to_same_mutations(tmp_path):
    yaml = pytest.importorskip("yaml")
    data = json.loads((EXAMPLES / "mutations.json").read_text())
    yaml_path = tmp_path / "mutations.yaml"
    yaml_path.write_text(yaml.safe_dump(data, sort_keys=False))
    assert load_mutations(yaml_path) == load_mutations(EXAMPLES / "mutations.json")


def test_environment_load_reports_yaml_error_as_model_error(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "bad.env.yaml"
    p.write_text("a: 1\n b: [unclosed\n")
    with pytest.raises(ModelError, match="invalid YAML"):
        SecurityEnvironment.load(p)